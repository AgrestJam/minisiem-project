# Roadmap — Osoba 2 (FRONTEND) — `AgrestJam`

> Projekt: **miniSIEM** (Laboratoria 08–09, Programowanie Skryptowe).
> Twoja osobista roadmapa frontendu: **gotowe bloki kodu do wklejenia** z dokładną lokalizacją.
> Roadmapa backendu (Partner 1): `docs/ROADMAP_PERSON1_BACKEND.md`.

**Legenda statusów:** ✅ ZROBIONE (już w repozytorium) • 🔧 DO ZROBIENIA (kod poniżej)

**Workflow Git (spec. §5.1):** gałęzie `etap2-ui`, `etap5-ui`, `etap7-deploy` → małe commity →
Pull Request → Code Review z Partnerem 1 → merge na `main`.

---

## Etap 0 — Uruchomienie pakietu startowego ✅ ZROBIONE

Repozytorium z importem `starter/`. Twoja lokalna weryfikacja:
`python -m http.server 5500 --bind 127.0.0.1` w `frontend/` → `http://127.0.0.1:5500`,
logowanie `admin / Admin123!` oraz `analyst / Analyst123!`, zakładki *Monitoring* / *Konfiguracja*,
CRUD hostów działa bez błędów w konsoli DevTools.

## Etap 1 — RBAC w UI + Rejestr IP ✅ ZROBIONE

Zaimplementowane (znać to na obronę):
- `frontend/index.html`: meta-tag **Content-Security-Policy** (`script-src 'self'`, `connect-src` na backend) — OWASP A02/A05:2025.
- `frontend/js/api.js`: pełny klient `iocsApi` (`getAll`, `create`, `update`, `remove`) wzorcowy na `hostsApi`.
- `frontend/js/app.js`:
  - `onLoginSuccess` — ukrycie zakładki `#navConfig` klasą `.hidden` dla roli innej niż `ADMIN`;
  - `renderIocsAdminTable` — wiersze tabeli przez `createEl`/`textContent` (zakaz `innerHTML`),
    odznaki statusu (`badge-trusted`/`badge-banned`/`badge-unknown`), `<select>` zmiany statusu
    (`iocsApi.update`) i usuwanie przez `askDeleteConfirmation` + `<dialog id="confirmDeleteDialog">`;
  - helper `formatUtcTimestamp` (czytelny znacznik `last_seen`).

Weryfikacja: analityk nie widzi *Konfiguracji*; admin robi pełny CRUD rejestru IP;
`"127.0.0.1 & whoami"` → błąd 422 display w bannerze; brak `innerHTML` w kodzie.

---

## Etap 2 — Telemetria w UI 🔧 DO ZROBIENIA

### 2.1. `frontend/js/api.js` — `logsApi.getTelemetry`

Zastąp metodę `getTelemetry` w obiekcie `logsApi`:

```javascript
  async getTelemetry(hostId) {
    const res = await request(`/hosts/${encodeURIComponent(hostId)}/telemetry`);
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać metryk maszyny."));
    }
    return await res.json();
  },
```

### 2.2. `frontend/js/app.js` — `handleFetchTelemetry` (replace the TODO body)

```javascript
async function handleFetchTelemetry(host, telemetryBox) {
  showDashboardStatus("");
  try {
    const data = await logsApi.getTelemetry(host.id);

    clearContainer(telemetryBox);
    telemetryBox.appendChild(createEl("span", { text: `CPU: ${Number(data.cpu_percent).toFixed(1)}%` }));
    telemetryBox.appendChild(createEl("span", { text: `RAM: ${Number(data.ram_percent).toFixed(1)}%` }));
    telemetryBox.appendChild(createEl("span", { text: `Dysk: ${Number(data.disk_percent).toFixed(1)}%` }));
    telemetryBox.appendChild(createEl("span", { text: `Uptime: ${data.uptime}` }));

    const statusClass =
      data.status === "OK" ? "badge-ok" : data.status === "WARNING" ? "badge-warning" : "badge-offline";
    telemetryBox.appendChild(
      createEl("span", {
        children: [createEl("span", { className: ["siem-badge", statusClass], text: data.status })],
      })
    );
  } catch (err) {
    clearContainer(telemetryBox);
    telemetryBox.appendChild(
      createEl("span", {
        children: [createEl("span", { className: ["siem-badge", "badge-offline"], text: "OFFLINE" })],
      })
    );
    showDashboardStatus(`Telemetria [${host.hostname}]: ${err.message}`, "error");
  }
}
```

**Weryfikacja:** *Odśwież metryki* pokazuje realne CPU/RAM/Dysk/Uptime dla obu maszyn;
maszyna niedostępna → odznaka `OFFLINE` + komunikat w `#dashboardStatus` (bez awarii UI).

---

## Etap 5 — Tabela alertów, KPI, modal `raw_log`, Dark/Light, higiena sesji 🔧 DO ZROBIENIA

### 5.1. `frontend/js/api.js` — `logsApi.fetchHostLogs` i `logsApi.getAlerts`

Zastąp obie metody TODO w obiekcie `logsApi`:

```javascript
  async fetchHostLogs(hostId) {
    const res = await request(`/hosts/${encodeURIComponent(hostId)}/logs`, { method: "POST" });
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać i przeanalizować logów."));
    }
    return await res.json();
  },

  async getAlerts(filters = {}) {
    const params = new URLSearchParams();
    if (filters.severity) params.append("severity", filters.severity);
    if (filters.host_id) params.append("host_id", filters.host_id);
    const query = params.toString();
    const res = await request(`/alerts${query ? `?${query}` : ""}`);
    if (!res.ok) {
      throw new Error(await extractErrorMessage(res, "Nie udało się pobrać listy alertów."));
    }
    return await res.json();
  },
```

### 5.2. `frontend/js/app.js` — `initThemeToggle` (replace the TODO body)

Wstaw nad funkcją (przy zmiennej `cachedHosts`):

```javascript
const THEME_STORAGE_KEY = "minisiem-theme";
```

```javascript
function initThemeToggle() {
  const toggleBtn = document.querySelector("#themeToggle");
  if (!toggleBtn) return;

  // Odczyt trwałego wyboru motywu z localStorage (F5 nie gubi motywu)
  if (localStorage.getItem(THEME_STORAGE_KEY) === "dark") {
    document.body.classList.add("dark");
  }
  toggleBtn.textContent = document.body.classList.contains("dark") ? "Motyw jasny" : "Motyw ciemny";

  toggleBtn.addEventListener("click", () => {
    const isDark = document.body.classList.toggle("dark");
    localStorage.setItem(THEME_STORAGE_KEY, isDark ? "dark" : "light");
    toggleBtn.textContent = isDark ? "Motyw jasny" : "Motyw ciemny";
  });
}
```

### 5.3. `frontend/js/app.js` — `handleCollectLogs` (replace the TODO body)

```javascript
async function handleCollectLogs(host) {
  showDashboardStatus(`Pobieranie i analiza logów z maszyny ${host.hostname}...`, "info");
  try {
    const summary = await logsApi.fetchHostLogs(host.id);
    showDashboardStatus(
      `Maszyna ${host.hostname}: pobrano ${summary.fetched_records} zdarzeń, ` +
        `archiwum: ${summary.archive_file ?? "brak"}, utworzono ${summary.alerts_created} alertów.`,
      summary.alerts_created > 0 ? "success" : "info"
    );
    await loadAlerts();
    await loadIocsAdmin();
  } catch (err) {
    showDashboardStatus(`Potok logów [${host.hostname}]: ${err.message}`, "error");
  }
}
```

### 5.4. `frontend/js/app.js` — `renderAlertsTable` + `openRawLogModal` (replace both TODO bodies)

```javascript
function openRawLogModal(alertItem) {
  const dialog = document.querySelector("#rawLogDialog");
  const metaEl = document.querySelector("#rawLogMeta");
  const contentEl = document.querySelector("#rawLogContent");
  if (!dialog || !metaEl || !contentEl) return;

  const hostName =
    cachedHosts.find((host) => host.id === alertItem.host_id)?.hostname ?? `ID ${alertItem.host_id}`;

  // OWASP A05:2025 — WyŁĄCZNIE textContent (nigdy innerHTML): złośliwe znaczniki w logu
  // (np. login <img_src=x_onerror=alert(1)>) renderują się jako czysty tekst.
  metaEl.textContent =
    `Czas (UTC): ${formatUtcTimestamp(alertItem.timestamp)} • Maszyna: ${hostName} • ` +
    `Typ: ${alertItem.alert_type} • Poziom: ${alertItem.severity} • ` +
    `Źródłowe IP: ${alertItem.source_ip} • Użytkownik: ${alertItem.target_user}`;
  contentEl.textContent = String(alertItem.raw_log ?? "");
  dialog.showModal();
}

function renderAlertsTable(alerts) {
  const tbody = document.querySelector("#alertsBody");
  if (!tbody) return;

  clearContainer(tbody);

  // KPI PRZED sprawdzeniem pustej listy — filtry bez wyników zerują liczniki do 0
  const totalEl = document.querySelector("#kpiAlertsTotal");
  const criticalEl = document.querySelector("#kpiCriticalCount");
  if (totalEl) totalEl.textContent = String(alerts.length);
  if (criticalEl) {
    criticalEl.textContent = String(alerts.filter((item) => item.severity === "CRITICAL").length);
  }

  if (alerts.length === 0) {
    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", {
            className: "siem-muted",
            text: "Brak zarejestrowanych alertów dla wybranych kryteriów.",
            attrs: { colspan: "8" },
          }),
        ],
      })
    );
    return;
  }

  for (const alertItem of alerts) {
    const severityClass =
      alertItem.severity === "CRITICAL"
        ? "badge-critical"
        : alertItem.severity === "WARNING"
          ? "badge-warning"
          : "badge-info";
    const hostName =
      cachedHosts.find((host) => host.id === alertItem.host_id)?.hostname ?? `#${alertItem.host_id}`;

    const detailsBtn = createEl("button", {
      className: "siem-btn",
      text: "Pokaż log",
      attrs: { type: "button" },
    });
    detailsBtn.addEventListener("click", () => openRawLogModal(alertItem));

    tbody.appendChild(
      createEl("tr", {
        children: [
          createEl("td", { className: "siem-mono", text: formatUtcTimestamp(alertItem.timestamp) }),
          createEl("td", { text: hostName }),
          createEl("td", {
            children: [
              createEl("span", { className: ["siem-badge", severityClass], text: alertItem.severity }),
            ],
          }),
          createEl("td", { className: "siem-mono", text: alertItem.alert_type }),
          createEl("td", { className: "siem-mono", text: alertItem.source_ip }),
          createEl("td", { text: alertItem.target_user }),  // dane niezaufane — tylko textContent!
          createEl("td", { text: alertItem.message }),
          createEl("td", { children: [detailsBtn] }),
        ],
      })
    );
  }
}
```

### 5.5. `frontend/js/app.js` — `clearSensitiveDOM` (replace the function body)

```javascript
function clearSensitiveDOM() {
  cachedHosts = [];
  // Higiena sesji: fizyczne usunięcie danych z DOM + wyzerowanie liczników KPI
  clearContainer(document.querySelector("#hostsContainer"));
  clearContainer(document.querySelector("#alertsBody"));
  clearContainer(document.querySelector("#hostsListAdmin"));
  clearContainer(document.querySelector("#iocListAdmin"));
  for (const selector of ["#kpiHostsCount", "#kpiAlertsTotal", "#kpiCriticalCount"]) {
    const el = document.querySelector(selector);
    if (el) el.textContent = "0";
  }
  showDashboardStatus("");
  showConfigStatus("");
}
```

**Weryfikacja Etapu 5:** motyw persists po F5; `trigger_ssh_events.py --test-html-login` →
login `<img_src=x_onerror=alert(1)>` widoczny w tabeli i modalu jako zwykły tekst,
zero wykonanego JS, zero błędów CSP w konsoli; po wylogowaniu DOM czysty, KPI = 0.

### 5.6. `frontend/style.css` — autorska warstwa wizualna (replace the ENTIRE file)

```css
/* =================================================================== */
/* style.css — Autorska warstwa wizualna miniSIEM (Etap 5)              */
/* Paleta: zmienne CSS w :root (jasny) oraz body.dark (ciemny).         */
/* siem.css i auth.css konsumują te zmienne — nie zmieniaj ich nazw!    */
/* =================================================================== */

:root {
  --bg: #f2f5f9;
  --card-bg: #ffffff;
  --text: #17222e;
  --muted: #5f6b7a;
  --primary: #1d4ed8;
  --border: #d6dee8;
  --radius: 10px;

  --critical-color: #dc2626;
  --warning-color: #d97706;
  --ok-color: #15803d;
  --info-color: #2563eb;
}

body.dark {
  --bg: #0d1117;
  --card-bg: #161b26;
  --text: #e7ebf2;
  --muted: #98a2b3;
  --primary: #60a5fa;
  --border: #2b3444;

  --critical-color: #f87171;
  --warning-color: #fbbf24;
  --ok-color: #4ade80;
  --info-color: #93c5fd;
}

*,
*::before,
*::after {
  box-sizing: border-box;
}

body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
  line-height: 1.55;
  transition: background-color 0.25s ease, color 0.25s ease;
}

h1,
h2,
h3 {
  line-height: 1.25;
  letter-spacing: -0.01em;
}

/* Nagłówek i nawigacja */
.site-header {
  position: sticky;
  top: 0;
  z-index: 20;
  background: var(--card-bg);
  border-bottom: 1px solid var(--border);
  padding: 0.7rem 1rem;
  box-shadow: 0 1px 8px rgb(15 23 42 / 0.08);
}

.site-nav {
  max-width: 1240px;
  margin: 0 auto;
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 0.75rem;
}

.site-brand strong {
  font-size: 1.15rem;
  color: var(--primary);
}

.site-controls {
  display: flex;
  align-items: center;
  gap: 0.75rem;
}

/* Przyciski — stan focus (dostępność) i hover */
button {
  font-family: inherit;
}

button:focus-visible,
input:focus-visible,
select:focus-visible,
a:focus-visible {
  outline: 2px solid var(--primary);
  outline-offset: 2px;
}

/* Stopka */
.site-footer {
  border-top: 1px solid var(--border);
  background: var(--card-bg);
  color: var(--muted);
  padding: 1rem;
  text-align: center;
  font-size: 0.85rem;
}

/* Okna modalne — przyciemnione tło */
.siem-dialog::backdrop {
  background: rgb(8 12 18 / 0.55);
}

/* Komunikaty banera statusu */
.siem-status-banner.info {
  border-color: var(--info-color);
  color: var(--info-color);
}
```

> Sprawdź po wklejeniu: jasny motyw, `body.dark` (przełącznik), karty, tabele, focus-visible.
> Zakaz stylów liniowych `style="..."` w HTML — nie dodawaj ich w `index.html`.

---

## Etap 6 — README.md (piszesz Ty; Partner 1 weryfikuje backend) 🔧

Zastąp zawartość `README.md` szkicem poniżej (uzupełnij domenę i nazwy maszyn):

```markdown
# miniSIEM — system monitorowania zdarzeń bezpieczeństwa

Projekt końcowy (Laboratoria 08–09), Programowanie Skryptowe, Cyberbezpieczeństwo.
Aplikacja klient–serwer (FastAPI + vanilla JS ES6) monitorująca maszyny, przyrostowo
zbierająca i archiwizująca logi w Apache Parquet oraz korelująca incydenty SOC w pandas.

**Funkcje:** telemetria maszyn (LOCAL/SSH) • przyrostowe pobieranie logów z archiwizacją
dowóową `.parquet` • Rejestr Reputacji IP (TRUSTED/BANNED/UNKNOWN) • detekcja
BRUTE_FORCE / PRIVILEGED_ACCOUNT_ATTACK / CROSS_HOST_ATTACK • panel z RBAC (ADMIN/ANALYST).

## Wymagania i środowisko
- Python 3.10+ (zależności z `backend/requirements.txt`), przeglądarka z ES6 i `<dialog>`.
- Monitorowane maszyny: 1× WINDOWS + 1× LINUX/MACOS; tryby LOCAL (psutil/subprocess) i SSH (paramiko).
- Uprawnienia: Windows — terminal jako Administrator (dziennik Security, Event ID 4625);
  Linux — użytkownik w grupie `adm`/`systemd-journal` lub `sudo -n`.

## Instalacja i uruchomienie (Quick Start)
1. `cd backend && python -m venv .venv` → aktywuj → `pip install -r requirements.txt`
2. `cp .env.example .env` → ustaw `SECRET_KEY` (min. 32 znaki) i poświadczenia SSH.
3. `python seed.py` → `python run.py` (API: http://127.0.0.1:8000, Swagger: /docs)
4. `cd frontend && python -m http.server 5500 --bind 127.0.0.1` → http://127.0.0.1:5500
5. Konta startowe: `admin / Admin123!` (ADMIN), `analyst / Analyst123!` (ANALYST).

## Przegląd REST API
| Metoda | Ścieżka | Uprawnienia | Opis |
|---|---|---|---|
| POST | /api/auth/login, /register | publiczne | sesja JWT + ciasteczko HttpOnly |
| GET/POST/PUT/DELETE | /api/hosts[...] | GET: zalogowany; reszta: ADMIN | maszyny monitorowane |
| GET/POST/PUT/DELETE | /api/iocs[...] | GET: zalogowany; reszta: ADMIN | rejestr reputacji IP |
| GET | /api/hosts/{id}/telemetry | zalogowany | metryki CPU/RAM/dysk/uptime |
| POST | /api/hosts/{id}/logs | zalogowany | potok ETL: pobranie + Parquet + korelacja |
| GET | /api/alerts?severity=&host_id= | zalogowany | lista alertów z filtrami |

## Reguły detekcji SOC i bezpieczeństwo
- BRUTE_FORCE: ≥5 nieudanych prób z 1 IP w ruchomym oknie 5 min → CRITICAL.
- PRIVILEGED_ACCOUNT_ATTACK: próby na root/admin/administrator; ≥3 w 5 min → CRITICAL.
- CROSS_HOST_ATTACK: ten sam IP na innych maszynach w 30 min → CRITICAL + auto-BAN.
- Rejestr IP: UNKNOWN→WARNING, TRUSTED→wyciszenie, BANNED→CRITICAL.
- OWASP: RBAC 401/403, CSP `script-src 'self'`, `shell=False`, walidacja `ipaddress`,
  ochrona Path Traversal, `textContent` bez `innerHTML`, sekrety wyłącznie w `.env`.

## Weryfikacja i testy
- `python tools/trigger_ssh_events.py` (Linux SSH) / `tools\trigger_win_events.ps1` (Windows 4625)
- `--test-html-login` / `-TestHtmlLogin`: test XSS — login HTML renderuje się jako tekst.
- Oczekiwany rezultat: alerty w panelu, wpisy w `ip_registry`, archiwa `.parquet` w `backend/storage/`.

## Autorzy
- <Imię i nazwisko — patynowskim> (backend)
- <Imię i nazwisko — AgrestJam> (frontend)
```

---

## Etap 7 — Hosting: Oracle Always Free + domena 🔧 (wspólny z Partnerem 1)

Backend, Caddy/HTTPS i systemd instaluje **Partner 1** (ROADMAP_PERSON1_BACKEND.md, sekcja 7).
Twoje zadania frontendowe:

### 7.1. `frontend/js/api.js` — tryb produkcyjny (same-origin)

Zastąp blok definicji `API_HOST` / `API_BASE` (linie 15–21):

```javascript
// Etap 7 (produkcja): na serwerze Oracle z domeną frontend i API współdzielą jeden origin
// (reverse proxy Caddy) — API_BASE = same-origin. Lokalnie (127.0.0.1:5500 + :8000)
// zachowują dev-addrasy. Dzięki temu ciasteczko HttpOnly SameSite=Lax działa bez CORS.
const IS_LOCAL_DEV =
  window.location.hostname === "127.0.0.1" || window.location.hostname === "localhost";
const API_HOST = window.location.hostname === "localhost" ? "localhost" : "127.0.0.1";
const API_BASE = IS_LOCAL_DEV
  ? `http://${API_HOST}:8000/api`
  : `${window.location.origin}/api`;
```

### 7.2. `frontend/index.html` — CSP pod produkcję

Zastąp meta-tag CSP (dodaj domenę produkcyjną do `connect-src`; `'self'` i tak obejmuje
same-origin API, wpisy `127.0.0.1` zostają na development):

```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https://minisiem.twojadomena.example http://127.0.0.1:8000 http://localhost:8000;">
```

### 7.3. Wdrożenie i weryfikacja produkcyjna
1. Frontend jest statyczny (czyste pliki) — Caddy serwuje `/opt/minisiem/frontend` (Caddyfile u Partnera 1).
   Aktualizacja na serwerze: `cd /opt/minisiem && git pull && sudo systemctl reload caddy`.
2. Testy na `https://<domena>`:
   - logowanie `admin` → ciasteczko `access_token` (`HttpOnly`, `Secure`) → F5 keeps session;
   - `#navConfig` ukryte dla analityka; pełny CRUD hostów/IP dla admina;
   - *Odśwież metryki* i *Pobierz i analizuj logi* działają na maszynie LOCAL (Oracle) i SSH;
   - Dark mode + localStorage; brak błędów CSP w konsoli; `raw_log` w modalu jako tekst.
3. Sprawdź also: `https://<domena>/api/` zwraca JSON stanu serwera (proxy `/api/*`).

---

## Definition of Done — frontend (odhaczaj)
- [x] CSP meta-tag (`script-src 'self'`) ✅ (Etap 1)
- [x] Zakładka *Konfiguracja* ukryta dla ANALYST ✅ (Etap 1)
- [x] `iocsApi` + `renderIocsAdminTable` (badge, zmiana statusu, `<dialog>` potwierdzenia) ✅ (Etap 1)
- [ ] Telemetria na kartach maszyn (CPU/RAM/Dysk/Uptime + odznaka statusu) — Etap 2
- [ ] `fetchHostLogs` + `getAlerts` (filtry severity/host_id w query string) — Etap 5
- [ ] KPI: `#kpiAlertsTotal`, `#kpiCriticalCount` (zerowanie przy pustym filtrze) — Etap 5
- [ ] Tabela alertów + modal `raw_log` wyłącznie przez `createEl`/`textContent` — Etap 5
- [ ] `clearSensitiveDOM` po wylogowaniu (kontenery + 3 liczniki KPI) — Etap 5
- [ ] `initThemeToggle` + `localStorage` (motyw persists po F5) — Etap 5
- [ ] Autorski `style.css`: `:root` + `body.dark`, komplet zmiennych, brak stylów liniowych — Etap 5
- [ ] Zero `innerHTML`, `eval()`, `alert()`, `confirm()` w JS; zero zewnętrznych bibliotek CDN
- [ ] README.md según §5.2 (7 sekcji) — Etap 6
- [ ] Działanie na produkcji (Oracle + domena, HTTPS, same-origin API) — Etap 7

## Wspólna praca przed obroną (Lab 10)
Przeprowadźcie wzajemny code walkthrough (każdy zna 100% kodu — pytają indywidualnie obie osoby):
backend (Partner 1 prowadzi): modele → RBAC → kolektor → Parquet → korelacja;
frontend (Ty prowadzisz): api.js → app.js → bezpieczny DOM (`createEl`/`textContent`) → CSP → motyw.