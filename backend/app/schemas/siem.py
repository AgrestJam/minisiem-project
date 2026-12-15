"""
Schematy walidacji i serializacji Pydantic v2 dla systemu miniSIEM (app/schemas/siem.py).

Wzorzec gotowy ze startera:
- Schematy `HostCreate`, `HostUpdate`, `HostResponse` (przykład użycia `Field`, `Literal[...]`,
  `@field_validator` z modułem `ipaddress` oraz `ConfigDict(from_attributes=True)`).

Zaimplementowano w Etapie 1 (kontrakt z Sekcji 3.2 `miniSIEM_specyfikacja.md`):
- `IOCCreate`, `IOCUpdate`, `IOCResponse` — rejestr reputacji adresów IP (`ip_registry`).
- `TelemetryResponse` — bieżące metryki kondycji maszyny (CPU, RAM, dysk, uptime, status).
- `LogFetchResponse` — podsumowanie pojedynczego uruchomienia potoku pobrania i analizy logów.
- `AlertResponse` — serializacja pojedynczego incydentu (tabela alertów + modal `raw_log`).
"""
import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


# =====================================================================
# 1. WZORZEC GOTOWY: Schematy dla monitorowanych maszyn (Host)
# =====================================================================

class HostCreate(BaseModel):
    hostname: str = Field(..., min_length=2, max_length=100)
    ip_address: str
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] = "WINDOWS"
    connection_mode: Literal["LOCAL", "SSH"] = "LOCAL"
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    is_active: bool = True

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje i normalizuje adres IPv4/IPv6 (ValueError -> HTTP 422 w FastAPI)."""
        return str(ipaddress.ip_address(value.strip()))


class HostUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=2, max_length=100)
    ip_address: str | None = None
    os_type: Literal["WINDOWS", "LINUX", "MACOS"] | None = None
    connection_mode: Literal["LOCAL", "SSH"] | None = None
    ssh_user: str | None = Field(default=None, max_length=64)
    ssh_port: int | None = Field(default=None, ge=1, le=65535)
    is_active: bool | None = None

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return str(ipaddress.ip_address(value.strip()))


class HostResponse(BaseModel):
    id: int
    hostname: str
    ip_address: str
    os_type: str
    connection_mode: str
    ssh_user: str | None
    ssh_port: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 2. ETAP 1 (ZROBIONE): Schematy Rejestru IP — IOCCreate, IOCUpdate, IOCResponse
# =====================================================================

class IOCCreate(BaseModel):
    """Schema wejścia dla dodania nowego adresu do rejestru reputacji."""

    ip_address: str
    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] = "UNKNOWN"
    notes: str | None = Field(default=None, max_length=255)

    @field_validator("ip_address")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        """Waliduje poprawność formatu IPv4/IPv6 (ValueError -> HTTP 422 w FastAPI)."""
        return str(ipaddress.ip_address(value.strip()))


class IOCUpdate(BaseModel):
    """Schema częściowej aktualizacji wpisu — wszystkie pola modyfikowalne są opcjonalne."""

    status: Literal["TRUSTED", "BANNED", "UNKNOWN"] | None = None
    notes: str | None = Field(default=None, max_length=255)


class IOCResponse(BaseModel):
    """Schema odpowiedzi serializująca obiekt ORM `IPRegistry`."""

    id: int
    ip_address: str
    status: str
    notes: str | None
    last_seen: datetime

    model_config = ConfigDict(from_attributes=True)


# =====================================================================
# 3. ETAP 1 (ZROBIONE): Schematy TelemetryResponse, LogFetchResponse, AlertResponse
# =====================================================================

class TelemetryResponse(BaseModel):
    """Bieżące metryki kondycji maszyny zwracane do karty hosta (Schemat 3.2 — bez tabeli ORM)."""

    host_id: int
    hostname: str
    os_type: str
    connection_mode: str
    cpu_percent: float
    ram_percent: float
    disk_percent: float
    uptime: str
    status: Literal["OK", "WARNING", "OFFLINE"]
    checked_at: datetime


class LogFetchResponse(BaseModel):
    """Podsumowanie pojedynczego uruchomienia potoku pobrania i analizy logów."""

    host_id: int
    fetched_records: int
    archive_file: str | None
    alerts_created: int


class AlertResponse(BaseModel):
    """Schema wyjścia pojedynczego incydentu (tabela alertów + okno podglądu `raw_log`)."""

    id: int
    host_id: int
    timestamp: datetime
    alert_type: str
    source_ip: str
    target_user: str
    severity: str
    message: str
    raw_log: str

    model_config = ConfigDict(from_attributes=True)