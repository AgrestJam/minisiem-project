"""
Modele relacyjne SQLAlchemy 2.0 dla systemu miniSIEM (app/models/siem.py).

Wzorzec gotowy ze startera:
- `Host` (`hosts`) — rejestr monitorowanych maszyn (`LOCAL` / `SSH`; `WINDOWS` / `LINUX` / `MACOS`).

Zaimplementowano w Etapie 1 (kontrakt z Sekcji 3.1 `miniSIEM_specyfikacja.md`):
- `LogSource` (`log_sources`) — stan przyrostowego pobierania logów (znacznik `last_fetch`).
- `LogArchive` (`log_archives`) — rejestr plików archiwów `.parquet w backend/storage/`.
- `IPRegistry` (`ip_registry`) — rejestr reputacji adresów IP (`TRUSTED` / `BANNED` / `UNKNOWN`).
- `Alert` (`alerts`) — wykryte incydenty bezpieczeństwa z niemodyfikowalnym polem `raw_log`.
"""
from datetime import datetime, timezone
from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def utc_now() -> datetime:
    """Zwraca bieżący znacznik czasu UTC świadomy strefy czasowej."""
    return datetime.now(timezone.utc)


class Host(Base):
    """Wzorcowy model ORM monitorowanej maszyny (tabela `hosts`)."""

    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    hostname: Mapped[str] = mapped_column(String(100), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    os_type: Mapped[str] = mapped_column(String(20), nullable=False)  # WINDOWS | LINUX | MACOS
    connection_mode: Mapped[str] = mapped_column(String(20), nullable=False, default="LOCAL")  # LOCAL | SSH
    ssh_user: Mapped[str | None] = mapped_column(String(64), nullable=True)
    ssh_port: Mapped[int] = mapped_column(Integer, nullable=False, default=22)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    # Etap 1: relacje kaskadowe (delete-orphan) do modeli zależnych od maszyny.
    log_sources: Mapped[list["LogSource"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    log_archives: Mapped[list["LogArchive"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    alerts: Mapped[list["Alert"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )


class LogSource(Base):
    """Stan przyrostowego pobierania logów dla pojedynczej maszyny (tabela `log_sources`)."""

    __tablename__ = "log_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    log_type: Mapped[str] = mapped_column(String(30), nullable=False, default="security")
    last_fetch: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    host: Mapped["Host"] = relationship(back_populates="log_sources")


class LogArchive(Base):
    """Rejestr dowodowych archiwów `.parquet` zapisanych w `backend/storage/` (tabela `log_archives`)."""

    __tablename__ = "log_archives"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    host: Mapped["Host"] = relationship(back_populates="log_archives")


class IPRegistry(Base):
    """Rejestr reputacji adresów IP — Threat Intelligence / IoC (tabela `ip_registry`)."""

    __tablename__ = "ip_registry"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), unique=True, index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="UNKNOWN")  # TRUSTED | BANNED | UNKNOWN
    notes: Mapped[str | None] = mapped_column(String(255), nullable=True)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)


class Alert(Base):
    """Wykryty incydent bezpieczeństwa po przejściu przez silnik korelacji (tabela `alerts`)."""

    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    host_id: Mapped[int] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), index=True, nullable=False
    )
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    alert_type: Mapped[str] = mapped_column(String(50), nullable=False)
    source_ip: Mapped[str] = mapped_column(String(45), index=True, nullable=False)
    target_user: Mapped[str] = mapped_column(String(100), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), index=True, nullable=False)  # INFO | WARNING | CRITICAL
    message: Mapped[str] = mapped_column(String(500), nullable=False)
    raw_log: Mapped[str] = mapped_column(Text, nullable=False)

    host: Mapped["Host"] = relationship(back_populates="alerts")