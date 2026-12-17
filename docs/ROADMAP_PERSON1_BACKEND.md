# Roadmap — Osoba 1 (BACKEND) — `patynowskim`

> Projekt: **miniSIEM** (Laboratoria 08–09, Programowanie Skryptowe).
> Ten dokument to Twoja osobista, szczegółowa roadmapa backendu: **gotowe bloki kodu do wklejenia**
> z dokładną lokalizacją (plik + miejsce). Pełna specyfikacja: `miniSIEM_specyfikacja.md` w katalogu głównym.
> Roadmapa frontendu (Partner 2): `docs/ROADMAP_PERSON2_FRONTEND.md`.

**Legenda statusów:** ✅ ZROBIONE (już w repozytorium) • 🔧 DO ZROBIENIA (kod poniżej)

**Workflow Git (wymagany przez spec. §5.1):**
1. `git checkout -b etap2-telemetry` (lub `etap3-logs`, `etap4-korelacja`, `etap7-deploy`)
2. małe, czytelne commity → Pull Request → wzajemny Code Review z Partnerem 2 → merge na `main`.
3. Po merge: `git checkout main && git pull`.

---

## Etap 0 — Uruchomienie pakietu startowego ✅ ZROBIONE

Commit: `chore: initialize shared repository from starter package (Etap 0 - Zero-Edit Boot)` (12.12.2026, `patynowskim`).

Wykonane: repozytorium z importem `starter/` + specyfikacja + diagramy; `.gitignore` wyklucza `.venv/`, `.env`, `*.db`, `backend/storage/*.parquet`, `__pycache__/`.

Twoje sprawdzenie lokalne (raz, na własnej maszynie):
```bash
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1        # Windows PowerShell
pip install -r requirements.txt
Copy-Item .env.example .env          # ustaw własny SECRET_KEY (min. 32 znaki) + SSH_*
python seed.py
python run.py                        # terminal jako Administrator (odczyt dziennika Security)
```
Frontend: `python -m http.server 5500 --bind 127.0.0.1` w katalogu `frontend/` → `http://127.0.0.1:5500`.
Konta: `admin / Admin123!` (ADMIN), `analyst / Analyst123!` (ANALYST). Swagger: `http://127.0.0.1:8000/docs`.

---

## Etap 1 — Warstwa danych, RBAC, Rejestr IP ✅ ZROBIONE

Commity (12–15.12.2026): modele ORM, schematy Pydantic, endpointy `/api/iocs*` + RBAC.

Zaimplementowane ( znać to na obronę — pytają obie osoby ):
- `backend/app/models/siem.py`: **5 modeli** SQLAlchemy 2.0 — `Host` (+relacje `cascade="all, delete-orphan"`), `LogSource`, `LogArchive`, `IPRegistry`, `Alert`.
- `backend/app/models/__init__.py`: rejestracja wszystkich modeli w `Base.metadata`.
- `backend/app/schemas/siem.py`: `IOCCreate` / `IOCUpdate` / `IOCResponse` (walidacja `ipaddress`, `Literal`, `Field`), `TelemetryResponse`, `LogFetchResponse`, `AlertResponse`.
- `backend/app/routers/siem.py`: pełny CRUD `/api/iocs*` (400 duplikat, 404 brak, 403 dla ANALYST) + `Depends(get_current_user)` na **wszystkich** trasach (401).

Weryfikacja Etapu 1 (przejdź przez to przed Etapem 2):
- `GET /api/iocs` bez tokenu → **401**; tokenem analityka → **200** (tylko odczyt).
- `POST /api/iocs` tokenem analityka → **403**; `admin` → **201**.
- `POST /api/iocs` z `"ip_address": "127.0.0.1 & whoami"` → **422**.
- Powtórny ten sam IP → **400**. `PUT`/`DELETE` nieistniejącego ID → **404**.

---

## Etap 2 — Bezpieczne wywołania systemowe i telemetria 🔧 DO ZROBIENIA

### 2.1. `backend/app/services/log_collector.py` — importy

Zamienij blok importów (linie 7–24) na:

```python
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timedelta, timezone

import psutil

from app.core.config import (
    SSH_DEFAULT_USER,
    SSH_KEY_FILE,
    SSH_PASSWORD,
    SSH_TIMEOUT,
    TELEMETRY_WARN_CPU,
    TELEMETRY_WARN_DISK,
    TELEMETRY_WARN_RAM,
)
from app.models.siem import Host
from app.services.remote_client import RemoteClient
```

### 2.2. `log_collector.py` — helpery (wstaw Nad klasą `LogCollector`, po importach)

```python
def _format_uptime(seconds: float) -> str:
    """Formatuje czas pracy w czytelnej postaci: '3d 4h 12m' / '4h 12m' / '12m'."""
    total = int(seconds)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    return f"{minutes}m"


def _evaluate_status(is_active: bool, cpu: float, ram: float, disk: float) -> str:
    """Status kondycji wg progów TELEMETRY_WARN_* z config.py: OFFLINE / WARNING / OK."""
    if not is_active:
        return "OFFLINE"
    if cpu >= TELEMETRY_WARN_CPU or ram >= TELEMETRY_WARN_RAM or disk >= TELEMETRY_WARN_DISK:
        return "WARNING"
    return "OK"
```

### 2.3. `log_collector.py` — `run_local_command` (replace the TODO body, keep the signature)

```python
    @staticmethod
    def run_local_command(args: list[str], timeout: int = 15) -> tuple[str, str]:
        """
        Bezpieczne uruchomienie procesu lokalnego (OWASP A05:2025):
        shell=False, jawny timeout, kodowanie UTF-8 z errors="replace".
        Zwraca krotkę (stdout, stderr) — również przy błędzie/timeout.
        """
        try:
            completed = subprocess.run(
                args,
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            return (completed.stdout or "").strip(), (completed.stderr or "").strip()
        except subprocess.TimeoutExpired:
            return "", f"Przekroczono limit czasu ({timeout}s) wykonania: {shlex.join(args)}"
        except OSError as exc:
            return "", f"Błąd uruchomienia procesu '{args[0]}': {exc}"
```

### 2.4. `log_collector.py` — `run_local_powershell`

```python
    @staticmethod
    def run_local_powershell(ps_script: str, timeout: int = 15) -> tuple[str, str]:
        """
        Jednoliniowy skrypt PowerShell bezpośrednio przez proces `powershell`
        (bez pośrednictwa cmd.exe), tryb nieinteraktywny, wyjście UTF-8.
        """
        return LogCollector.run_local_command(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; " + ps_script,
            ],
            timeout=timeout,
        )
```

### 2.5. `log_collector.py` — `collect_host_telemetry` (replace the TODO body)

```python
    @staticmethod
    def collect_host_telemetry(host: Host) -> dict:
        """
        Metryki CPU / RAM / dysk / uptime dla trybu LOCAL (psutil) lub SSH (RemoteClient),
        ze statusem OK / WARNING / OFFLINE. Błędy SSH -> ConnectionError / RuntimeError.
        """
        checked_at = datetime.now(timezone.utc)

        if not host.is_active:
            return {
                "host_id": host.id,
                "hostname": host.hostname,
                "os_type": host.os_type,
                "connection_mode": host.connection_mode,
                "cpu_percent": 0.0,
                "ram_percent": 0.0,
                "disk_percent": 0.0,
                "uptime": "--",
                "status": "OFFLINE",
                "checked_at": checked_at,
            }

        if host.connection_mode == "LOCAL":
            cpu = float(psutil.cpu_percent(interval=0.5))
            ram = float(psutil.virtual_memory().percent)
            drive = os.environ.get("SystemDrive", "C:") + "\\" if host.os_type == "WINDOWS" else "/"
            disk = float(psutil.disk_usage(drive).percent)
            uptime_s = max(0.0, datetime.now().timestamp() - psutil.boot_time())
            cpu, ram, disk = round(cpu, 1), round(ram, 1), round(disk, 1)
        else:
            cpu, ram, disk, uptime_s = LogCollector._ssh_telemetry(host)

        return {
            "host_id": host.id,
            "hostname": host.hostname,
            "os_type": host.os_type,
            "connection_mode": host.connection_mode,
            "cpu_percent": cpu,
            "ram_percent": ram,
            "disk_percent": disk,
            "uptime": _format_uptime(uptime_s),
            "status": _evaluate_status(True, cpu, ram, disk),
            "checked_at": checked_at,
        }

    @staticmethod
    def _open_ssh(host: Host) -> RemoteClient:
        """Otwiera sesję SSH z poświadczeniami z .env; rzuca ConnectionError gdy rozłączenie."""
        ssh = RemoteClient(
            host=host.ip_address,
            user=host.ssh_user or SSH_DEFAULT_USER,
            port=host.ssh_port,
            password=SSH_PASSWORD,
            key_file=SSH_KEY_FILE,
            timeout=SSH_TIMEOUT,
        )
        ssh.__enter__()
        if not ssh.is_connected:
            raise ConnectionError(ssh.last_error or f"Nie udało się nawiązać sesji SSH z {host.ip_address}.")
        return ssh

    @staticmethod
    def _ssh_telemetry(host: Host) -> tuple[float, float, float, float]:
        """Zdalny odczyt metryk: WINDOWS (PowerShell/CIM) lub LINUX/MACOS (/proc, vmstat, top)."""
        ssh = LogCollector._open_ssh(host)
        try:
            if host.os_type == "WINDOWS":
                ps_script = (
                    "$os = Get-CimInstance Win32_OperatingSystem; "
                    "$cpu = (Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average; "
                    "$disk = Get-CimInstance Win32_LogicalDisk -Filter \"DeviceID='$($os.SystemDrive)'\"; "
                    "[pscustomobject]@{"
                    "Cpu = [math]::Round([double]$cpu, 1); "
                    "Ram = [math]::Round((1 - [double]$os.FreePhysicalMemory / [double]$os.TotalVisibleMemorySize) * 100, 1); "
                    "Disk = [math]::Round((1 - [double]$disk.FreeSpace / [double]$disk.Size) * 100, 1); "
                    "UptimeSec = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalSeconds"
                    "} | ConvertTo-Json -Compress"
                )
                stdout, stderr = ssh.run_ps(ps_script)
                if stdout is None or not stdout.strip():
                    raise ConnectionError(f"Telemetria SSH [{host.hostname}]: {stderr or 'brak odpowiedzi'})".replace(")", ""))
                data = json.loads(stdout)
                if isinstance(data, list):
                    data = data[0]
                return (
                    float(data.get("Cpu") or 0.0),
                    float(data.get("Ram") or 0.0),
                    float(data.get("Disk") or 0.0),
                    float(data.get("UptimeSec") or 0.0),
                )

            # LINUX / MACOS: jedna komenda z separatorami, wyniki w wierszach
            cmd = (
                "cat /proc/uptime; "
                "vmstat 1 2 | tail -1 | awk '{print $15}'; "
                "awk '/^MemTotal|^MemAvailable/ {print $2}' /proc/meminfo; "
                "df -P / | awk 'NR==2 {print $5}'"
            )
            stdout, stderr = ssh.run(cmd)
            if stdout is None or not str(stdout).strip():
                raise ConnectionError(f"Telemetria SSH [{host.hostname}]: {stderr or 'brak odpowiedzi'}")
            lines = [line.strip() for line in str(stdout).strip().splitlines()]
            uptime_s = float(lines[0].split()[0])
            idle = float(lines[1])
            cpu = max(0.0, min(100.0, 100.0 - idle))
            mem_total = float(lines[2])
            mem_avail = float(lines[3])
            ram = round((1.0 - mem_avail / mem_total) * 100, 1)
            disk = float(lines[4].rstrip("%"))
            return cpu, ram, disk, uptime_s
        finally:
            ssh.__exit__(None, None, None)
```

> **Uwaga (MACOS przez SSH):** `/proc` nie istnieje na macOS. Jeśli drugą maszyną jest macOS,
> zamiast gałęzi LINUX/MACOS dodaj osobną gałąź `host.os_type == "MACOS"` z komendą
> `top -l 1 -n 0 | grep 'CPU usage'; sysctl -n kern.boottime; df -P / | awk 'NR==2 {print $5}'`
> (RAM z `top ... | grep PhysMem`, best-effort parsing). Wymagane tylko, gdy zespół monitoruje macOS.

### 2.6. `backend/app/routers/siem.py` — endpoint telemetrii

Dodaj importy (na górze pliku, po istniejących):

```python
from app.core.config import SSH_DEFAULT_USER, SSH_KEY_FILE, SSH_PASSWORD, SSH_TIMEOUT
from app.services.log_collector import LogCollector
from app.services.remote_client import RemoteClient
from app.models.siem import Alert, Host, IPRegistry, LogArchive, LogSource, utc_now
from app.schemas.siem import (
    AlertResponse, HostCreate, HostResponse, HostUpdate,
    IOCCreate, IOCResponse, IOCUpdate, LogFetchResponse, TelemetryResponse,
)
```

Zastąp zaślepkę `get_host_telemetry` (sekcja 3) całością:

```python
@router.get(
    "/hosts/{host_id}/telemetry",
    response_model=TelemetryResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie bieżących metryk zasobów maszyny (CPU, RAM, Dysk, Uptime)",
)
def get_host_telemetry(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> dict:
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )
    try:
        return LogCollector.collect_host_telemetry(host)
    except ConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd połączenia SSH z maszyną {host.hostname}: {exc}",
        ) from exc
    except (TimeoutError, RuntimeError, PermissionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna {host.hostname} jest niedostępna: {exc}",
        ) from exc
```

**Weryfikacja Etapu 2:** przycisk *Odśwież metryki* pokazuje realne wartości dla obu maszyn (LOCAL + SSH);
wyłączona maszyna zdalna → czytelny komunikat w `#dashboardStatus` (502/503), serwer nie upada.

---

## Etap 3 — Przyrostowe pobieranie logów + archiwizacja Parquet 🔧 DO ZROBIENIA

### 3.1. `log_collector.py` — `LINUX_PATTERNS` (replace the empty dict)

```python
    LINUX_PATTERNS: dict[str, re.Pattern[str]] = {
        # "Invalid user <USER> from <IP>" — próba na nieistniejące konto
        "INVALID_USER": re.compile(r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"),
        # "Failed password for [invalid user] <USER> from <IP>" — odrzucone hasło
        "FAILED_LOGIN": re.compile(
            r"Failed password for(?:\s+invalid user)?\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
        ),
        # Wiersz auditu sudo: "user : TTY=...; PWD=...; USER=root ; COMMAND=..."
        "SUDO_USAGE": re.compile(
            r"(?:sudo\[\d+\]:\s+)?(?P<user>\S+)\s+:\s+TTY=[^;]+;\s*PWD=[^;]+;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<command>.+)"
        ),
        # Odrzucenie autoryzacji sudo: "authentication failure; ... user=<U> ... rhost=<IP>"
        "SUDO_AUTH_FAILURE": re.compile(
            r"authentication failure;.*?\buser=(?P<user>\S+)(?:.*?\brhost=(?P<ip>\S+))?"
        ),
    }

    # Linia "Failed password for invalid user X ..." klasyfikowana jako INVALID_USER
    INVALID_USER_INLINE: re.Pattern[str] = re.compile(
        r"Failed password for invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
    )
```

### 3.2. `log_collector.py` — `build_windows_4625_ps_query`

```python
    @staticmethod
    def build_windows_4625_ps_query(last_fetch: datetime | None = None, max_initial: int = 30) -> str:
        """
        Zapytanie PowerShell do dziennika Security (Event ID 4625), niezależne od wersji językowej
        systemu (odczyt przez [xml] + EventData Data Name), wynik serializowany do JSON.
        Przyrostowo od last_fetch (StartTime) lub max_initial najnowszych zdarzeń przy pierwszym uruchomieniu.
        """
        if last_fetch is not None:
            if last_fetch.tzinfo is None:
                last_fetch = last_fetch.replace(tzinfo=timezone.utc)
            start_local = last_fetch.astimezone().strftime("%Y-%m-%d %H:%M:%S")
            since_clause = (
                "$h.StartTime = [datetime]::ParseExact("
                f"'{start_local}', 'yyyy-MM-dd HH:mm:ss', "
                "[System.Globalization.CultureInfo]::InvariantCulture); "
                "$max = 500"
            )
        else:
            since_clause = f"$max = {int(max_initial)}"
        return (
            "$ErrorActionPreference = 'Stop'; "
            "try { "
            "$h = @{ LogName = 'Security'; Id = 4625 }; "
            f"{since_clause} "
            "$events = Get-WinEvent -FilterHashtable $h -MaxEvents $max; "
            "$events | ForEach-Object { "
            "$x = [xml]$_.ToXml(); "
            "$d = $x.Event.EventData.Data; "
            "[pscustomobject]@{ "
            "Time = ($_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss') + 'Z'); "
            "User = ($d | Where-Object { $_.Name -eq 'TargetName' }).'#text'; "
            "Ip = ($d | Where-Object { $_.Name -eq 'IpAddress' }).'#text'; "
            "Raw = $_.ToXml() "
            "} "
            "} | ConvertTo-Json -Depth 3 -Compress; "
            "} catch { '[]' }"
        )
```

> Uwaga: `Get-WinEvent` rzuca wyjątek, gdy brak pasujących zdarzeń — blok `try { ... } catch { '[]' }`
> gwarantuje poprawny JSON przy pustym dzienniku. Filtrowanie przyrostowe potwierdza dodatkowo
> `collect_host_logs` (odrzucanie rekordów ze znacznikiem `<= last_fetch`).

### 3.3. `log_collector.py` — `build_linux_journalctl_args`

```python
    @staticmethod
    def build_linux_journalctl_args(last_fetch: datetime | None = None, use_sudo: bool = False) -> list[str]:
        """
        Argumenty journalctl: usługi SSH (ssh.service / sshd.service) + identyfikator sudo,
        JSON Lines (--output json), bez pagera, strefa UTC (--utc), przyrostowo od last_fetch
        (lub ostatnie 24 h przy pierwszym uruchomieniu). Opcjonalnie nieinteraktywne sudo -n.
        """
        args: list[str] = ["sudo", "-n"] if use_sudo else []
        args += ["journalctl", "--no-pager", "--quiet", "--utc", "--output", "json"]
        if last_fetch is not None:
            if last_fetch.tzinfo is None:
                last_fetch = last_fetch.replace(tzinfo=timezone.utc)
            args += ["--since", last_fetch.strftime("%Y-%m-%d %H:%M:%S")]
        else:
            args += ["--since", "24 hours ago"]
        args += ["-u", "ssh.service", "-u", "sshd.service", "-t", "sudo"]
        return args
```

### 3.4. `log_collector.py` — `build_macos_log_args` (tylko gdy monitorujecie macOS)

```python
    @staticmethod
    def build_macos_log_args(last_fetch: datetime | None = None) -> list[str]:
        """Odczyt dziennika macOS (`log show`) dla sshd/sudo z przyrostowym filtrem czasu."""
        args = ["log", "show", "--style", "json"]
        if last_fetch is not None:
            if last_fetch.tzinfo is None:
                last_fetch = last_fetch.replace(tzinfo=timezone.utc)
            start_local = last_fetch.astimezone().strftime("%Y-%m-%d %H:%M:%S")
        else:
            start_local = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        args += ["--start", start_local]
        args += ["--predicate", 'process == "sshd" OR process == "sudo"']
        return args
```

### 3.5. `log_collector.py` — `parse_ssh_message`

```python
    @staticmethod
    def parse_ssh_message(message: str, timestamp: datetime, raw_entry: str | None = None) -> dict | None:
        """
        Dopasuje komunikat SSH/sudo do LINUX_PATTERNS i zwraca znormalizowany słownik 6 pól
        (timestamp, source_ip, alert_type, target_user, message, raw_log) lub None.
        Odporny na nietypowe znaki w nazwie konta (m.in. znaczniki HTML z --test-html-login).
        """
        text = (message or "").strip()
        if not text:
            return None
        raw = raw_entry or text

        alert_type: str | None = None
        match: re.Match[str] | None = None

        match = LogCollector.LINUX_PATTERNS["INVALID_USER"].search(text)
        if match:
            alert_type = "INVALID_USER"
        else:
            match = LogCollector.INVALID_USER_INLINE.search(text)
            if match:
                alert_type = "INVALID_USER"

        if match is None:
            match = LogCollector.LINUX_PATTERNS["FAILED_LOGIN"].search(text)
            alert_type = "FAILED_LOGIN"

        if match is None:
            match = LogCollector.LINUX_PATTERNS["SUDO_USAGE"].search(text)
            alert_type = "SUDO_USAGE"

        if match is None:
            match = LogCollector.LINUX_PATTERNS["SUDO_AUTH_FAILURE"].search(text)
            alert_type = "SUDO_USAGE"

        if match is None:
            return None

        fields = match.groupdict()
        user = (fields.get("user") or "?").strip()
        ip = (fields.get("ip") or "").strip()

        if alert_type == "SUDO_USAGE":
            command = (fields.get("command") or "").strip()
            message_text = (
                f"Zdarzenie sudo: użytkownik '{user}' uruchomił {command}"
                if command
                else f"Odrzucona autoryzacja sudo dla użytkownika '{user}'"
            )
        elif ip:
            message_text = f"Nieudane logowanie ({alert_type}): konto '{user}' z adresu {ip}"
        else:
            message_text = f"Zdarzenie {alert_type}: konto '{user}' (konsola lokalna, bez adresu sieciowego)"

        return {
            "timestamp": timestamp,
            "source_ip": ip if ip else "LOCAL_CONSOLE",
            "alert_type": alert_type,
            "target_user": user[:100],
            "message": message_text[:500],
            "raw_log": raw,
        }
```

### 3.6. `log_collector.py` — `parse_windows_json_output`

```python
    @staticmethod
    def parse_windows_json_output(stdout: str) -> list[dict]:
        """
        Przetwarza JSON z build_windows_4625_ps_query (pojedynczy obiekt LUB lista obiektów)
        na listę znormalizowanych słowników 6 pól z kodem WIN_FAILED_LOGIN.
        """
        if not stdout or not stdout.strip():
            return []
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            return []

        records: list[dict] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            try:
                ts = datetime.fromisoformat(str(item.get("Time", "")).replace("Z", "+00:00"))
            except ValueError:
                ts = datetime.now(timezone.utc)
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            else:
                ts = ts.astimezone(timezone.utc)

            user = str(item.get("User") or "?").strip() or "?"
            ip = str(item.get("Ip") or "").strip()
            raw = str(item.get("Raw") or json.dumps(item, ensure_ascii=False))

            records.append({
                "timestamp": ts,
                "source_ip": ip if ip and ip != "-" else "LOCAL_CONSOLE",
                "alert_type": "WIN_FAILED_LOGIN",
                "target_user": user[:100],
                "message": (
                    f"Nieudane logowanie Windows (Event ID 4625): konto '{user}'"
                    + (f" z adresu {ip}" if ip and ip != "-" else " (lokalnie)")
                )[:500],
                "raw_log": raw,
            })
        return records
```

### 3.7. `log_collector.py` — `collect_host_logs`

```python
    @staticmethod
    def collect_host_logs(
        host: Host,
        last_fetch: datetime | None = None,
        ssh_client: RemoteClient | None = None,
    ) -> list[dict]:
        """
        Przyrostowe pobranie zdarzeń bezpieczeństwa (WINDOWS: 4625; LINUX/MACOS: sshd + sudo)
        i normalizacja do słowników 6-kluczowych zgodnych z EXPECTED_COLUMNS (Parquet).
        Zdalnie: shlex.join(args) bezpiecznie łączy argumenty ze spacjami.
        """
        if host.connection_mode == "SSH" and ssh_client is None:
            raise ValueError("Maszyna w trybie SSH wymaga aktywnej sesji RemoteClient.")

        os_type = (host.os_type or "").upper()
        records: list[dict] = []

        if os_type == "WINDOWS":
            query = LogCollector.build_windows_4625_ps_query(last_fetch)
            if host.connection_mode == "SSH":
                stdout, stderr = ssh_client.run_ps(query)
            else:
                stdout, stderr = LogCollector.run_local_powershell(query, timeout=30)
            if stdout is None or (stderr and not str(stdout).strip()):
                raise RuntimeError(f"Brak danych z dziennika Security [{host.hostname}]: {stderr or 'brak odpowiedzi'}")
            records = LogCollector.parse_windows_json_output(str(stdout))
            # Gwarancja przyrostowości (filtr czasowy po parsowaniu, niezależnie od strefy hosta)
            if last_fetch is not None:
                cutoff = last_fetch if last_fetch.tzinfo else last_fetch.replace(tzinfo=timezone.utc)
                records = [r for r in records if r["timestamp"] > cutoff]

        elif os_type in ("LINUX", "MACOS"):
            args = (
                LogCollector.build_macos_log_args(last_fetch)
                if os_type == "MACOS"
                else LogCollector.build_linux_journalctl_args(last_fetch)
            )
            if host.connection_mode == "SSH":
                stdout, stderr = ssh_client.run(shlex.join(args))
            else:
                stdout, stderr = LogCollector.run_local_command(args, timeout=30)
            if stdout is None or not str(stdout).strip():
                raise RuntimeError(f"Brak danych z dziennika systemowego [{host.hostname}]: {stderr or 'pusta odpowiedź'}")

            entries: list[dict] = []
            text = str(stdout).strip()
            try:
                parsed = json.loads(text)  # macOS: jeden obiekt JSON (lista)
                if isinstance(parsed, list):
                    entries = [e for e in parsed if isinstance(e, dict)]
                elif isinstance(parsed, dict):
                    entries = [parsed]
            except json.JSONDecodeError:
                for line in text.splitlines():  # Linux: JSON Lines (journalctl -o json)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(entry, dict):
                        entries.append(entry)

            for entry in entries:
                message = str(entry.get("MESSAGE") or entry.get("eventMessage") or entry.get("message") or "")
                if not message:
                    continue
                record = LogCollector.parse_ssh_message(
                    message, LogCollector._parse_entry_timestamp(entry), raw_entry=message
                )
                if record is not None:
                    records.append(record)

        return records

    @staticmethod
    def _parse_entry_timestamp(entry: dict) -> datetime:
        """Znacznik czasu wpisu dziennika (journalctl: mikrosekundy epoch; macOS: ISO 8601)."""
        raw_ts = entry.get("__REALTIME_TIMESTAMP")
        if raw_ts is not None:
            try:
                return datetime.fromtimestamp(int(raw_ts) / 1_000_000, tz=timezone.utc)
            except (ValueError, TypeError, OSError):
                pass
        raw_iso = entry.get("timestamp")
        if raw_iso:
            try:
                parsed = datetime.fromisoformat(str(raw_iso).replace("Z", "+00:00"))
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)
```

### 3.8. `backend/app/services/log_analyzer.py` — archiwizacja Parquet

Zamienij importy (linie 7–11) na:

```python
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import STORAGE_DIR
from app.models.siem import Alert, IPRegistry
```

Replace the three TODO methods:

```python
    @staticmethod
    def resolve_safe_storage_path(filename: str) -> Path:
        """
        Ochrona przed Path Traversal (OWASP A01:2025): kanonizacja ścieżki (resolve())
        i weryfikacja is_relative_to(STORAGE_DIR). Pusta/niedozwolona nazwa -> ValueError.
        """
        if not filename or not filename.strip():
            raise ValueError("Pusta nazwa pliku archiwum.")
        candidate = (STORAGE_DIR / filename.strip()).resolve()
        if not candidate.is_relative_to(STORAGE_DIR):
            raise ValueError(f"Odmowa operacji na ścieżce poza katalogiem archiwum: {filename!r}")
        return candidate

    @staticmethod
    def save_logs_to_parquet(records: list[dict], host_id: int) -> tuple[str, int]:
        """
        Zapis niepustej paczki zdarzeń do logs_host{host_id}_{UTC timestamp}.parquet
        (pyarrow, kompresja snappy, bez indeksu). Zwraca (filename, record_count) lub ("", 0).
        """
        if not records:
            return "", 0
        timestamp_tag = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        filename = f"logs_host{host_id}_{timestamp_tag}.parquet"
        frame = pd.DataFrame(records, columns=EXPECTED_COLUMNS)
        path = LogAnalyzer.resolve_safe_storage_path(filename)
        frame.to_parquet(path, index=False, compression="snappy", engine="pyarrow")
        return filename, len(records)

    @staticmethod
    def load_logs_from_parquet(filename: str) -> pd.DataFrame:
        """Bezpieczne wczytanie archiwum .parquet do pd.DataFrame (walidacja ścieżki)."""
        path = LogAnalyzer.resolve_safe_storage_path(filename)
        return pd.read_parquet(path, engine="pyarrow")
```

### 3.9. `backend/app/routers/siem.py` — potok ETL, kroki 1–3 (replace the `collect_and_analyze_logs` stub)

```python
@router.post(
    "/hosts/{host_id}/logs",
    response_model=LogFetchResponse,
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Uruchomienie przyrostowego pobrania logów, archiwizacji Parquet i korelacji pandas",
)
def collect_and_analyze_logs(
    host_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> LogFetchResponse:
    host = db.get(Host, host_id)
    if not host:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Nie znaleziono maszyny o ID={host_id}.",
        )

    # Krok 1: odczytaj lub utwórz stan przyrostowego pobierania (LogSource.last_fetch)
    log_source = db.scalars(select(LogSource).where(LogSource.host_id == host.id)).first()
    if log_source is None:
        log_source = LogSource(host_id=host.id, log_type="security")
        db.add(log_source)
        db.commit()
        db.refresh(log_source)

    # Krok 2: pobranie zdarzeń (LOCAL lub SSH; błędy zdalne -> 502/503)
    try:
        if host.connection_mode == "SSH":
            with RemoteClient(
                host=host.ip_address,
                user=host.ssh_user or SSH_DEFAULT_USER,
                port=host.ssh_port,
                password=SSH_PASSWORD,
                key_file=SSH_KEY_FILE,
                timeout=SSH_TIMEOUT,
            ) as ssh:
                if not ssh.is_connected:
                    raise ConnectionError(ssh.last_error or "Nie udało się nawiązać sesji SSH.")
                records = LogCollector.collect_host_logs(host, log_source.last_fetch, ssh)
        else:
            records = LogCollector.collect_host_logs(host, log_source.last_fetch, None)
    except ConnectionError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Błąd połączenia z maszyną {host.hostname}: {exc}",
        ) from exc
    except (TimeoutError, RuntimeError, PermissionError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Maszyna {host.hostname} nie zwróciła danych dziennika: {exc}",
        ) from exc

    # Krok 3: NAJPIERW archiwizacja dowodowa (.parquet + LogArchive + last_fetch), potem analiza
    archive_file: str | None = None
    if records:
        archive_file, record_count = LogAnalyzer.save_logs_to_parquet(records, host.id)
        if archive_file:
            db.add(LogArchive(host_id=host.id, filename=archive_file, record_count=record_count))
            log_source.last_fetch = utc_now()
            db.commit()

    # Kroki 4-6: korelacja SOC (Etap 4 — implementacja w sekcji 5 niniejszego dokumentu)
    alerts_created = 0
    if archive_file:
        new_alerts = LogAnalyzer.analyze_parquet(db, host.id, archive_file)
        for alert in new_alerts:
            db.add(alert)
        db.commit()
        alerts_created = len(new_alerts)

    return LogFetchResponse(
        host_id=host.id,
        fetched_records=len(records),
        archive_file=archive_file,
        alerts_created=alerts_created,
    )
```

**Weryfikacja Etapu 3:** `tools/trigger_ssh_events.py` / `tools/trigger_win_events.ps1` →
`POST /api/hosts/{id}/logs` tworzy `.parquet` w `backend/storage/` + wpis w `log_archives`;
ponowne wywołanie bez nowych zdarzeń → `fetched_records = 0`.

---

## Etap 4 — Wielowarstwowa korelacja SOC w pandas 🔧 DO ZROBIENIA

### 4.1. `log_analyzer.py` — `analyze_parquet` + helpery (replace the TODO method)

```python
    LOGIN_ALERT_TYPES: set[str] = {"FAILED_LOGIN", "INVALID_USER", "WIN_FAILED_LOGIN"}

    @staticmethod
    def _build_alert(host_id: int, row, alert_type: str, severity: str, message: str, raw_log: str) -> Alert:
        """Buduje nieskonfigurowany (jeszcze niezapisany) obiekt ORM Alert z wiersza DataFrame."""
        timestamp = row["timestamp"]
        if hasattr(timestamp, "to_pydatetime"):
            timestamp = timestamp.to_pydatetime()
        return Alert(
            host_id=host_id,
            timestamp=timestamp,
            alert_type=alert_type,
            source_ip=str(row["source_ip"]),
            target_user=str(row["target_user"])[:100],
            severity=severity,
            message=str(message)[:500],
            raw_log=str(raw_log),
        )

    @staticmethod
    def _rolling_window_counts(frame: pd.DataFrame, window_minutes: int) -> list[int]:
        """
        Liczba zdarzeń w ruchomym oknie czasowym `window_minutes` (włącznie z bieżącym wierszem),
        dla ramek posortowanych chronologicznie — pozycje odpowiadają wierszom `frame`.
        """
        if frame.empty:
            return []
        counts = frame.set_index("timestamp")["alert_type"].rolling(f"{window_minutes}min").count()
        return [int(c) for c in counts.fillna(0).tolist()]

    @staticmethod
    def analyze_parquet(db: Session, host_id: int, filename: str) -> list[Alert]:
        """
        Wielowarstwowa korelacja SOC (Etap 4 specyfikacji):
        A) filtrowanie IGNORED_LOCAL_SOURCES + synchronizacja IPRegistry (auto-UNKNOWN, last_seen),
        B) reputacja IP (TRUSTED skip / UNKNOWN WARNING / BANNED CRITICAL),
        C) BRUTE_FORCE w ruchomym oknie 5 min (próg 5),
        D) PRIVILEGED_ACCOUNT_ATTACK (próg 3 w oknie 5 min lub natychmiast dla BANNED),
        E) CROSS_HOST_ATTACK (30 min, inna maszyna) + automatyczny BANNED adresu.
        Zwraca listę obiektów Alert gotowych do zapisu (commit robi router).
        """
        frame = LogAnalyzer.load_logs_from_parquet(filename)
        if frame.empty:
            return []

        frame["timestamp"] = pd.to_datetime(frame["timestamp"], utc=True)
        frame = frame.sort_values("timestamp").reset_index(drop=True)

        # A) Odrzucenie zdarzeń bez kontekstu sieciowego (lokalna konsola)
        network = frame[~frame["source_ip"].isin(IGNORED_LOCAL_SOURCES)].copy()
        if network.empty:
            return []

        now = datetime.now(timezone.utc)
        registry: dict[str, IPRegistry] = {
            ioc.ip_address: ioc for ioc in db.scalars(select(IPRegistry)).all()
        }
        for ip in sorted(network["source_ip"].unique()):
            ip = str(ip)
            if ip in registry:
                registry[ip].last_seen = now
            else:
                new_ioc = IPRegistry(ip_address=ip, status="UNKNOWN", last_seen=now)
                db.add(new_ioc)
                registry[ip] = new_ioc

        alerts: list[Alert] = []

        for ip, group in network.groupby("source_ip"):
            reputation = registry[ip].status if ip in registry else "UNKNOWN"
            if reputation == "TRUSTED":
                continue  # Biała lista — wyciszenie fałszywych alarmów

            group = group.sort_values("timestamp").reset_index(drop=True)
            login_rows = group[group["alert_type"].isin(LogAnalyzer.LOGIN_ALERT_TYPES)]

            # D) Okna czasowe dla kont uprzywilejowanych (próg 3 w 5 min)
            priv_rows = login_rows[
                login_rows["target_user"].astype(str).str.strip().str.lower().isin(PRIVILEGED_USERS)
            ]
            priv_counts = LogAnalyzer._rolling_window_counts(priv_rows, BRUTE_FORCE_WINDOW_MINUTES)
            priv_by_ts: dict = {}
            for ts, cnt in zip(priv_rows["timestamp"].tolist(), priv_counts):
                priv_by_ts[ts] = max(priv_by_ts.get(ts, 0), cnt)

            # B) Alerty bazowe dla każdej próby logowania
            for _, row in login_rows.iterrows():
                user = str(row["target_user"]).strip()
                is_privileged = user.lower() in PRIVILEGED_USERS

                if is_privileged:
                    window_count = priv_by_ts.get(row["timestamp"], 1)
                    escalated = reputation == "BANNED" or window_count >= PRIVILEGED_ATTEMPT_THRESHOLD
                    alerts.append(LogAnalyzer._build_alert(
                        host_id, row, "PRIVILEGED_ACCOUNT_ATTACK",
                        "CRITICAL" if escalated else "WARNING",
                        f"Atak na konto uprzywilejowane '{user}': {window_count} prób "
                        f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z adresu {row['source_ip']}",
                        row["raw_log"],
                    ))
                    continue

                alerts.append(LogAnalyzer._build_alert(
                    host_id, row, str(row["alert_type"]),
                    "CRITICAL" if reputation == "BANNED" else "WARNING",
                    f"{row['alert_type']}: konto '{user}' z adresu {row['source_ip']}",
                    row["raw_log"],
                ))

            # C) Brute-Force: zagregowany alert CRITICAL przy przekroczeniu progu w oknie
            all_counts = LogAnalyzer._rolling_window_counts(login_rows, BRUTE_FORCE_WINDOW_MINUTES)
            breach_ts = None
            breach_count = 0
            for ts, cnt in zip(login_rows["timestamp"].tolist(), all_counts):
                if cnt >= BRUTE_FORCE_THRESHOLD:
                    breach_ts, breach_count = ts, cnt
                    break
            if breach_ts is not None:
                window_rows = login_rows[login_rows["timestamp"] <= breach_ts].tail(BRUTE_FORCE_THRESHOLD)
                target_user = str(window_rows["target_user"].iloc[-1])
                raw_log = "\n".join(str(value) for value in window_rows["raw_log"].tolist())
                breach_dt = breach_ts.to_pydatetime() if hasattr(breach_ts, "to_pydatetime") else breach_ts
                alerts.append(Alert(
                    host_id=host_id,
                    timestamp=breach_dt,
                    alert_type="BRUTE_FORCE",
                    source_ip=str(ip),
                    target_user=target_user[:100],
                    severity="CRITICAL",
                    message=(
                        f"Wykryto atak Brute-Force: {breach_count} nieudanych prób logowania "
                        f"w oknie {BRUTE_FORCE_WINDOW_MINUTES} min z IP {ip}"
                    )[:500],
                    raw_log=raw_log,
                ))

            # Alerty bazowe dla zdarzeń sudo z adresu sieciowego
            sudo_rows = group[group["alert_type"] == "SUDO_USAGE"]
            for _, row in sudo_rows.iterrows():
                alerts.append(LogAnalyzer._build_alert(
                    host_id, row, "SUDO_USAGE",
                    "CRITICAL" if reputation == "BANNED" else "WARNING",
                    f"Zdarzenie sudo: użytkownik '{row['target_user']}' z adresu {row['source_ip']}",
                    row["raw_log"],
                ))

        # E) Korelacja międzyhostowa: ten sam IP alertował na innej maszynie w oknie 30 min
        cross_cutoff = now - timedelta(minutes=CROSS_HOST_WINDOW_MINUTES)
        for ip, ioc in list(registry.items()):
            if ioc.status == "TRUSTED" or ioc.status == "BANNED":
                continue
            other_host_alert = db.scalars(
                select(Alert).where(
                    Alert.source_ip == ip,
                    Alert.host_id != host_id,
                    Alert.timestamp >= cross_cutoff,
                )
            ).first()
            if other_host_alert is not None:
                ioc.status = "BANNED"  # Automatyczna blokada adresu (auto-BAN)
                first_row = network[network["source_ip"] == ip].iloc[0]
                alerts.append(LogAnalyzer._build_alert(
                    host_id, first_row, "CROSS_HOST_ATTACK", "CRITICAL",
                    f"Attack cross-host: IP {ip} generował alerty na innych maszynach "
                    f"w oknie {CROSS_HOST_WINDOW_MINUTES} min — adres automatycznie zablokowany (BANNED)",
                    first_row["raw_log"],
                ))

        return alerts
```

### 4.2. `routers/siem.py` — `list_alerts` (replace the stub)

```python
@router.get(
    "/alerts",
    response_model=list[AlertResponse],
    status_code=status.HTTP_200_OK,
    tags=["Telemetry, Logs & Alerts"],
    summary="Pobranie listy alertów bezpieczeństwa z opcjonalnym filtrowaniem",
)
def list_alerts(
    severity: str | None = Query(default=None, description="Filtr poziomu: INFO, WARNING lub CRITICAL"),
    host_id: int | None = Query(default=None, description="Filtr identyfikatora maszyny"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> list[Alert]:
    stmt = select(Alert).order_by(Alert.timestamp.desc())
    if severity and severity.strip():
        stmt = stmt.where(Alert.severity == severity.strip().upper())
    if host_id is not None:
        stmt = stmt.where(Alert.host_id == host_id)
    return list(db.scalars(stmt).all())
```

**Weryfikacja Etapu 4:** 6 prób logowania → `BRUTE_FORCE` CRITICAL + wpis w `ip_registry`;
3 próby na `root`/`Administrator` → `PRIVILEGED_ACCOUNT_ATTACK` CRITICAL;
atak obu maszyn z tego samego IP → `CROSS_HOST_ATTACK` CRITICAL + status IP = `BANNED`.

---

## Etap 6 — README.md (wspólny; pisze Partner 2, Ty weryfikujesz backend) 🔧

Szkic gotowy do wklejenia jest w `docs/ROADMAP_PERSON2_FRONTEND.md`, sekcja „Etap 6".

---

## Etap 7 — Hosting: Oracle Cloud Always Free + domena 🔧

> Architektura produkcyjna: **Oracle Always Free (Arm Ampere A1, Ubuntu LTS)** hostinguje backend
> (maszyna `LOCAL`) **i** statyczne frontendy przez reverse proxy **Caddy** na OneDomain (same-origin
> → ciasteczka `HttpOnly SameSite=Lax` i CSP działają bez CORS). Druga monitorowana maszyna łączy się
> przez **SSH** (Windows z OpenSSH Server lub Linux/MACOS; maszyna za NAT — tunel Tailscale/frp).

### 7.1. Instancja i sieć (konsola OCI)
1. Create Instance → Always Free → Ampere A1 Flex (4 OCPU / 24 GB) lub 2× VM.Standard.E2.1.Micro, obraz **Ubuntu 22.04/24.04**, klucz SSH.
2. Virtual cloud network → Security List → ingress rules: **TCP 22, 80, 443** (0.0.0.0/0).
3. Domena: rekord **A** `minisiem.twojadomena.example` → publiczny IP instancji (+ `www` opcjonalnie). Propagacja do ~15 min.

### 7.2. Przygotowanie serwera (paste one-liners)
```bash
sudo apt update && sudo apt install -y python3-venv python3-pip git
sudo mkdir -p /opt/minisiem && sudo chown $USER $USER /opt/minisiem 2>/dev/null; true
git clone https://github.com/AgrestJam/minisiem-project.git /opt/minisiem
cd /opt/minisiem/backend
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
```
Edytuj `/opt/minisiem/backend/.env` (NIGDY nie commituj!):
```bash
SECRET_KEY=$(openssl rand -hex 32)   # wstaw wygenerowaną wartość do pliku .env
SSH_DEFAULT_USER=<user drugiej maszyny>
SSH_KEY_FILE=     # lub SSH_PASSWORD=
COOKIE_SECURE=1   # patrz 7.5
CORS_ORIGINS=https://minisiem.twojadomena.example
```
```bash
.venv/bin/python seed.py    # inicjalizacja siem.db + konta admin/analyst + host LOCAL
```

### 7.3. Usługa systemd (backend) — `/etc/systemd/system/minisiem.service`
```ini
[Unit]
Description=miniSIEM FastAPI backend
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=ubuntu
WorkingDirectory=/opt/minisiem/backend
ExecStart=/opt/minisiem/backend/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
```
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now minisiem
curl -s http://127.0.0.1:8000/ | python3 -m json.tool   # {"status": "online", ...}
```
> `run.py` ma `reload=True` (dev) — na produkcji celowo używamy uvicorn bez reload.

### 7.4. Caddy (HTTPS + same-origin frontend/API)
```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy
```
`/etc/caddy/Caddyfile` (replace the whole file):
```
minisiem.twojadomena.example {
    root * /opt/minisiem/frontend
    encode gzip
    handle /api/* {
        reverse_proxy 127.0.0.1:8000
    }
    file_server
}
```
```bash
sudo systemctl reload caddy    # Caddy sam żąda certyfikatu Let's Encrypt (80/443 muszą być otwarte w OCI)
```

### 7.5. Patchy backendu pod produkcję (wklej)

**`backend/app/core/config.py`** — po `CORS_ORIGINS` dopisz:
```python
# Produkcja: dodatkowe źródła CORS z .env (np. https://minisiem.twojadomena.example)
_EXTRA_CORS_ORIGINS: list[str] = [
    origin.strip() for origin in os.getenv("CORS_ORIGINS", "").split(",") if origin.strip()
]
CORS_ORIGINS: list[str] = [*CORS_ORIGINS, *_EXTRA_CORS_ORIGINS]

# Ciasteczko sesyjne Secure (True za HTTPS — reverse proxy kończy TLS)
COOKIE_SECURE: bool = os.getenv("COOKIE_SECURE", "0") == "1"
```

**`backend/app/routers/auth.py`** — import i flaga ciasteczka:
```python
from app.core.config import COOKIE_SECURE
```
w `login()` zamień:
```python
        secure=False,  # Na produkcji z HTTPS ustawić True
```
na:
```python
        secure=COOKIE_SECURE,
```

### 7.6. Weryfikacja produkcyjna
- `https://minisiem.twojadomena.example` → frontend; `https://.../api/...` → backend (Swagger: `https://.../docs` przez proxy NIE — `/docs` nie jest pod `/api/`; TESTuj `POST /api/auth/login` z przeglądarki).
- Logowanie `admin` → ciasteczko `HttpOnly Secure`; F5 → sesja survives.
- Rejestr hostów: host LOCAL = instancja Oracle; dodaj drugą maszynę SSH → *Odśwież metryki* zwraca realne dane.
- Backup: cron `0 3 * * * cp /opt/minisiem/backend/siem.db /opt/minisiem/backups/siem.db.$(date +\%F)`.

---

## Definition of Done — backend (odhaczaj)
- [ ] 5 modeli ORM ze składnią `select()` i relacjami cascade ✅ (Etap 1)
- [ ] RBAC: 401 bez sesji / 403 ANALYST na zapisach konfiguracji ✅ (Etap 1)
- [ ] `subprocess.run(..., shell=False, timeout=...)` + UTF-8 w LogCollector
- [ ] Telemetria LOCAL + SSH dla 2 maszyn (WINDOWS + LINUX/MACOS)
- [ ] Parquet: snappy, `EXPECTED_COLUMNS`, zapis PRZED analizą, `LogArchive` + `last_fetch`
- [ ] `resolve_safe_storage_path` ochrania przed Path Traversal (`is_relative_to`)
- [ ] `BRUTE_FORCE` (rolling 5 min), `PRIVILEGED_ACCOUNT_ATTACK` (3/5 min), `CROSS_HOST_ATTACK` (30 min + auto-BAN)
- [ ] `IGNORED_LOCAL_SOURCES` odfiltrowane przed rejestracją IP
- [ ] Błędy SSH → 502/503 (bez nieobsłużonych wyjątków w terminalu)
- [ ] Zero pakietów spoza `requirements.txt`; sekrety tylko w `.env`
- [ ] Wdrożenie na Oracle Always Free + domena z HTTPS (Etap 7)