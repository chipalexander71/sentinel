# Sentinel — Local Security Monitor

## Architecture & Design Document

---

## 1. Overview

Sentinel is a lightweight, locally-run supplemental security tool designed to augment (not replace) commercial antivirus software. It provides file scanning, integrity monitoring, process inspection, network surveillance, and automated threat lookups — all running from a single Python application on the local machine.

**Target Platform:** Windows 10/11 (primary), with Linux/macOS compatibility where possible  
**Language:** Python 3.11+  
**UI:** Flask-based local web dashboard (runs on `localhost:5000`)

---

## 2. Feature Modules

### Module 1: YARA Scanner (`scanner/yara_engine.py`)

Scans files in user-defined directories against a library of YARA rules.

- **On-demand scanning** — User triggers a scan of specific files, folders, or drives
- **Scheduled scanning** — Configurable cron-style schedules (e.g., daily at 2 AM)
- **Rule management** — Load rules from local `.yar` files; supports custom + community rules
- **Scan profiles** — Quick Scan (Downloads, Temp, Desktop), Full Scan (all user dirs), Custom
- **Results** — Matched rule name, file path, match strings, severity tag, timestamp

**Key Dependencies:** `yara-python`

```
┌─────────────────────────────────────┐
│           YARA Scanner              │
├─────────────────────────────────────┤
│  Rule Loader ──► Rule Cache         │
│       │                             │
│  Scan Queue ──► Worker Pool (4x)    │
│       │              │              │
│  File Iterator   Match Evaluator    │
│                      │              │
│              Results Collector       │
└─────────────────────────────────────┘
```

### Module 2: File Integrity Monitor (`monitor/integrity.py`)

Detects unauthorized modifications to critical files by maintaining a baseline hash database.

- **Baseline generation** — SHA-256 hash snapshot of monitored directories
- **Real-time watch** — Uses filesystem events to detect changes as they happen
- **Change classification:**
  - `CREATED` — New file appeared
  - `MODIFIED` — Hash changed from baseline
  - `DELETED` — File removed
  - `RENAMED` — File moved/renamed
- **Monitored paths** — User-configurable; defaults include:
  - `C:\Windows\System32` (critical OS files)
  - `C:\Program Files` (installed software)
  - Startup folders / registry run key targets
  - User-specified sensitive directories
- **Exclusions** — Configurable ignore patterns (e.g., `.log`, `.tmp`, known update paths)

**Key Dependencies:** `watchdog`, `hashlib`

```
┌──────────────────────────────────────────────┐
│         File Integrity Monitor               │
├──────────────────────────────────────────────┤
│                                              │
│  Baseline DB (SQLite)                        │
│    ├── path | sha256 | size | mtime          │
│    └── last_verified timestamp               │
│                                              │
│  Watchdog Observer                           │
│    ├── FileSystemEventHandler                │
│    │     ├── on_created ──► hash + log       │
│    │     ├── on_modified ──► rehash + diff   │
│    │     ├── on_deleted ──► alert            │
│    │     └── on_moved ──► update record      │
│    └── Polling fallback (network drives)     │
│                                              │
│  Scheduled Re-verify (full baseline check)   │
└──────────────────────────────────────────────┘
```

### Module 3: Process Inspector (`monitor/processes.py`)

Monitors running processes and checks them against known-malicious indicators.

- **Process enumeration** — Periodic snapshot of all running processes
- **Hash checking** — SHA-256 of process executable path checked against:
  - Local blocklist (curated known-bad hashes)
  - MalwareBazaar hash database (daily auto-update)
  - Optional VirusTotal lookup for unknowns
- **Anomaly flags:**
  - Unsigned executables running from Temp/AppData
  - Processes with misspelled names (e.g., `svch0st.exe`)
  - Abnormally high resource usage
  - Processes spawned by unexpected parents (e.g., Word launching PowerShell)
- **Process tree visualization** — Parent/child relationship mapping

**Key Dependencies:** `psutil`, `hashlib`

```
┌──────────────────────────────────────────────┐
│          Process Inspector                   │
├──────────────────────────────────────────────┤
│                                              │
│  Process Enumerator (psutil)                 │
│    ├── PID, name, exe path, cmdline          │
│    ├── parent PID, create time               │
│    ├── username, CPU%, memory%               │
│    └── network connections (per-process)     │
│                                              │
│  Hash Checker                                │
│    ├── Local blocklist lookup                │
│    ├── Known-good allowlist (whitelist)       │
│    └── Unknown ──► queue for VT lookup       │
│                                              │
│  Anomaly Detector                            │
│    ├── Name similarity check (Levenshtein)   │
│    ├── Path risk scoring                     │
│    ├── Parent-child rule engine              │
│    └── Resource threshold alerts             │
│                                              │
│  Snapshot Differ (detect new/exited procs)   │
└──────────────────────────────────────────────┘
```

### Module 4: Network Monitor (`monitor/network.py`)

Logs and analyzes outbound network connections for suspicious activity.

- **Connection logging** — Captures all active connections with process attribution
- **DNS monitoring** — Logs DNS queries (via packet capture or system DNS cache)
- **Threat intel matching:**
  - Connections to known-bad IPs/domains (blocklists: abuse.ch, Emerging Threats)
  - Connections to Tor exit nodes
  - Connections to recently-registered domains (< 30 days old)
  - GeoIP flagging for unusual destination countries
- **Alerts:**
  - Unexpected processes making outbound connections
  - Data exfiltration indicators (large outbound transfers from non-browser processes)
  - Beaconing detection (periodic connections at regular intervals)
- **Bandwidth tracking** — Per-process network usage over time

**Key Dependencies:** `psutil`, `scapy` (optional, for deeper packet inspection), `geoip2`

```
┌──────────────────────────────────────────────┐
│          Network Monitor                     │
├──────────────────────────────────────────────┤
│                                              │
│  Connection Poller (psutil.net_connections)   │
│    ├── local addr:port                       │
│    ├── remote addr:port                      │
│    ├── status (ESTABLISHED, LISTEN, etc.)    │
│    └── owning PID ──► process name           │
│                                              │
│  Threat Intel Engine                         │
│    ├── IP Blocklist (daily refresh)          │
│    ├── Domain Blocklist                      │
│    ├── GeoIP Resolver                        │
│    └── WHOIS age checker                     │
│                                              │
│  Behavioral Analyzer                         │
│    ├── Beaconing detector (interval stats)   │
│    ├── Exfil detector (volume thresholds)    │
│    └── Unusual process/port combos           │
│                                              │
│  Connection History (SQLite, rolling 7 days) │
└──────────────────────────────────────────────┘
```

### Module 5: VirusTotal Integration (`integrations/virustotal.py`)

Automates threat lookups via the VirusTotal API.

- **File hash lookups** — Check SHA-256 against VT's database (no file upload needed)
- **URL/domain lookups** — Check suspicious URLs found in network monitoring
- **IP lookups** — Enrich network monitor data with VT reputation scores
- **Rate limiting** — Free API tier: 4 requests/minute, 500/day; queue and prioritize
- **Caching** — Cache results locally (SQLite) to avoid redundant lookups; TTL: 24 hours
- **Auto-scan triggers:**
  - New files in Downloads folder
  - Unknown process hashes
  - Flagged network destinations

**Key Dependencies:** `requests`, VirusTotal API v3

```
┌──────────────────────────────────────────────┐
│        VirusTotal Integration                │
├──────────────────────────────────────────────┤
│                                              │
│  Request Queue (priority-sorted)             │
│    ├── HIGH: flagged by other modules        │
│    ├── MED: new/unknown files                │
│    └── LOW: periodic re-checks               │
│                                              │
│  Rate Limiter                                │
│    ├── Token bucket (4/min, 500/day)         │
│    └── Backoff + retry logic                 │
│                                              │
│  API Client                                  │
│    ├── /files/{hash}                         │
│    ├── /urls                                 │
│    ├── /ip_addresses/{ip}                    │
│    └── /domains/{domain}                     │
│                                              │
│  Result Cache (SQLite)                       │
│    └── hash | result_json | timestamp        │
└──────────────────────────────────────────────┘
```

---

## 3. Core Infrastructure

### 3.1 Event Bus (`core/events.py`)

All modules communicate through a central pub/sub event system. This keeps modules decoupled and makes it easy to add new modules later.

```
┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
│  YARA    │  │ Integrity│  │ Process  │  │ Network  │  │ VT       │
│ Scanner  │  │ Monitor  │  │ Inspector│  │ Monitor  │  │ Client   │
└────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘  └────┬─────┘
     │             │             │             │             │
     └──────┬──────┴──────┬──────┴──────┬──────┴──────┬──────┘
            │             │             │             │
            ▼             ▼             ▼             ▼
     ┌─────────────────────────────────────────────────────┐
     │                    EVENT BUS                        │
     │                                                     │
     │  Event Types:                                       │
     │    FILE_SCANNED    INTEGRITY_CHANGE   PROC_FLAGGED  │
     │    NET_ALERT       VT_RESULT          SCAN_COMPLETE │
     │    THREAT_DETECTED CONFIG_CHANGED                   │
     ├─────────────────────────────────────────────────────┤
     │             │              │             │           │
     ▼             ▼              ▼             ▼           ▼
  ┌───────┐  ┌─────────┐  ┌──────────┐  ┌─────────┐  ┌────────┐
  │ Logger│  │Dashboard│  │Alerting  │  │Database │  │  VT    │
  │       │  │ (Flask) │  │ Engine   │  │ Writer  │  │Enricher│
  └───────┘  └─────────┘  └──────────┘  └─────────┘  └────────┘
```

**Event Schema:**
```python
@dataclass
class SentinelEvent:
    event_type: str          # e.g., "THREAT_DETECTED"
    source_module: str       # e.g., "yara_scanner"
    severity: str            # "info", "low", "medium", "high", "critical"
    timestamp: datetime
    data: dict               # Module-specific payload
    correlation_id: str      # Links related events across modules
```

### 3.2 Database Layer (`core/database.py`)

SQLite for all persistent storage. Simple, zero-config, file-based — perfect for a local tool.

**Tables:**
| Table | Purpose |
|-------|---------|
| `scan_results` | YARA scan matches |
| `file_baselines` | Integrity monitor hash snapshots |
| `integrity_events` | File change log |
| `process_snapshots` | Periodic process listings |
| `process_alerts` | Flagged processes |
| `network_connections` | Connection history |
| `network_alerts` | Suspicious connection flags |
| `vt_cache` | VirusTotal API result cache |
| `threat_intel` | Blocklists (IPs, domains, hashes) |
| `config` | Runtime configuration |
| `audit_log` | All events for review |

### 3.3 Configuration (`core/config.py`)

YAML-based configuration file (`sentinel.yaml`):

```yaml
sentinel:
  db_path: "./data/sentinel.db"
  log_level: "INFO"
  log_file: "./logs/sentinel.log"

scanner:
  yara_rules_dir: "./rules/"
  scan_profiles:
    quick:
      - "~/Downloads"
      - "~/Desktop"
      - "%TEMP%"
    full:
      - "~/"
  max_file_size_mb: 100
  worker_threads: 4
  schedule: "0 2 * * *"  # daily at 2 AM

integrity:
  monitored_paths:
    - path: "C:\\Windows\\System32"
      recursive: true
      alert_on: [modified, deleted]
    - path: "~/Documents"
      recursive: true
      alert_on: [created, modified, deleted]
  exclude_patterns:
    - "*.log"
    - "*.tmp"
    - "~$*"
  baseline_refresh: "weekly"

processes:
  scan_interval_seconds: 30
  suspicious_paths:
    - "%TEMP%"
    - "%APPDATA%"
    - "C:\\Users\\*\\AppData\\Local\\Temp"
  name_spoof_targets:
    - "svchost.exe"
    - "csrss.exe"
    - "lsass.exe"
    - "explorer.exe"
  parent_child_rules:
    - parent: "WINWORD.EXE"
      child_blocked: ["powershell.exe", "cmd.exe", "wscript.exe"]
    - parent: "EXCEL.EXE"
      child_blocked: ["powershell.exe", "cmd.exe", "mshta.exe"]

network:
  poll_interval_seconds: 10
  blocklist_urls:
    - "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
    - "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
  flag_countries: []  # empty = don't flag by country
  beaconing_threshold:
    min_connections: 5
    interval_variance_pct: 15
  exfil_threshold_mb: 50
  connection_history_days: 7

virustotal:
  api_key: ""  # Set via environment variable SENTINEL_VT_API_KEY
  requests_per_minute: 4
  daily_limit: 500
  cache_ttl_hours: 24
  auto_lookup:
    new_downloads: true
    unknown_processes: true
    flagged_connections: true

dashboard:
  host: "127.0.0.1"
  port: 5000
  refresh_interval_seconds: 5

alerting:
  desktop_notifications: true
  sound_on_critical: true
  email:
    enabled: false
    smtp_server: ""
    smtp_port: 587
    from_addr: ""
    to_addr: ""
```

### 3.4 Alerting Engine (`core/alerting.py`)

Subscribes to the event bus and dispatches alerts based on severity.

| Severity | Action |
|----------|--------|
| `info` | Log only |
| `low` | Log + dashboard indicator |
| `medium` | Log + dashboard + desktop notification |
| `high` | Log + dashboard + desktop notification + sound |
| `critical` | All of the above + optional email alert |

---

## 4. Dashboard (Flask Web UI)

Local web dashboard at `http://127.0.0.1:5000` — provides visibility into everything Sentinel is doing.

### Pages:

**Dashboard Home (`/`)**
- Threat summary cards (critical/high/medium/low counts)
- Recent alerts timeline
- Module status indicators (running/stopped/error)
- System resource usage

**Scanner (`/scanner`)**
- Trigger on-demand scans
- View scan history and results
- Manage YARA rules (upload, enable/disable)
- Scan profile configuration

**File Integrity (`/integrity`)**
- Recent file changes
- Baseline status and last verification
- Add/remove monitored paths
- Acknowledge known changes

**Processes (`/processes`)**
- Live process list with risk indicators
- Process tree view
- Flagged process history
- Allowlist management

**Network (`/network`)**
- Active connections with process attribution
- Connection map (GeoIP visualization)
- Flagged connections
- Bandwidth by process (time series chart)

**Threat Intel (`/intel`)**
- VirusTotal lookup results
- Blocklist update status
- Manual hash/URL/IP lookup form

**Settings (`/settings`)**
- Edit `sentinel.yaml` via web form
- Module start/stop controls
- Log viewer
- Database maintenance (vacuum, export)

---

## 5. Project Structure

```
sentinel/
├── sentinel.yaml              # Main configuration
├── requirements.txt
├── run.py                     # Entry point
│
├── core/
│   ├── __init__.py
│   ├── events.py              # Event bus (pub/sub)
│   ├── database.py            # SQLite layer
│   ├── config.py              # YAML config loader
│   ├── alerting.py            # Alert dispatcher
│   ├── scheduler.py           # Task scheduling (APScheduler)
│   └── logging_config.py      # Structured logging setup
│
├── scanner/
│   ├── __init__.py
│   ├── yara_engine.py         # YARA rule compilation & scanning
│   ├── scan_profiles.py       # Quick/Full/Custom scan definitions
│   └── rules/                 # YARA rule files (.yar)
│       ├── malware/
│       ├── suspicious/
│       └── custom/
│
├── monitor/
│   ├── __init__.py
│   ├── integrity.py           # File integrity monitoring
│   ├── processes.py           # Process inspection
│   └── network.py             # Network connection monitoring
│
├── integrations/
│   ├── __init__.py
│   ├── virustotal.py          # VT API client
│   └── threat_feeds.py        # Blocklist downloader/parser
│
├── dashboard/
│   ├── __init__.py
│   ├── app.py                 # Flask app factory
│   ├── routes/
│   │   ├── home.py
│   │   ├── scanner.py
│   │   ├── integrity.py
│   │   ├── processes.py
│   │   ├── network.py
│   │   ├── intel.py
│   │   └── settings.py
│   ├── templates/
│   │   ├── base.html
│   │   ├── dashboard.html
│   │   ├── scanner.html
│   │   ├── integrity.html
│   │   ├── processes.html
│   │   ├── network.html
│   │   ├── intel.html
│   │   └── settings.html
│   └── static/
│       ├── css/
│       ├── js/
│       └── img/
│
├── data/
│   ├── sentinel.db            # SQLite database (auto-created)
│   └── threat_intel/          # Downloaded blocklists
│
├── logs/
│   └── sentinel.log
│
└── tests/
    ├── test_yara_engine.py
    ├── test_integrity.py
    ├── test_processes.py
    ├── test_network.py
    └── test_virustotal.py
```

---

## 6. Data Flow — Threat Detection Lifecycle

Here's how a threat flows through the system end-to-end:

```
  User downloads suspicious file
            │
            ▼
  ┌─────────────────────┐
  │  Integrity Monitor   │  detects new file in ~/Downloads
  │  (watchdog event)    │
  └─────────┬───────────┘
            │ FILE_CREATED event
            ▼
  ┌─────────────────────┐
  │  YARA Scanner        │  scans file against rules
  │  (triggered scan)    │
  └─────────┬───────────┘
            │ FILE_SCANNED event (match found)
            ▼
  ┌─────────────────────┐
  │  VirusTotal Client   │  looks up file hash
  │  (auto-lookup)       │
  └─────────┬───────────┘
            │ VT_RESULT event (confirmed malicious)
            ▼
  ┌─────────────────────┐
  │  Alerting Engine     │  severity: HIGH
  │                      │  → desktop notification
  │                      │  → dashboard alert
  │                      │  → log entry
  └─────────┬───────────┘
            │
            ▼
  ┌─────────────────────┐
  │  Dashboard           │  user sees alert, reviews details,
  │  (Flask UI)          │  takes action (quarantine/delete)
  └─────────────────────┘
```

---

## 7. Build Phases

### Phase 1 — Foundation (Week 1-2)
- [ ] Project scaffolding and config system
- [ ] SQLite database layer with all tables
- [ ] Event bus implementation
- [ ] Logging infrastructure
- [ ] Basic Flask app shell with dashboard home page

### Phase 2 — YARA Scanner (Week 3)
- [ ] YARA rule loading and compilation
- [ ] On-demand file scanning with worker pool
- [ ] Scan profiles (Quick/Full/Custom)
- [ ] Scanner dashboard page
- [ ] Community YARA rule starter pack

### Phase 3 — File Integrity Monitor (Week 4)
- [ ] Baseline generation (hash snapshots)
- [ ] Watchdog real-time monitoring
- [ ] Change detection and classification
- [ ] Integrity dashboard page

### Phase 4 — Process Inspector (Week 5)
- [ ] Process enumeration and hashing
- [ ] Name-spoof detection (Levenshtein distance)
- [ ] Parent-child rule enforcement
- [ ] Suspicious path detection
- [ ] Process dashboard page with tree view

### Phase 5 — Network Monitor (Week 6)
- [ ] Connection polling with process attribution
- [ ] Threat intel feed ingestion (blocklists)
- [ ] GeoIP resolution
- [ ] Beaconing and exfil detection
- [ ] Network dashboard page

### Phase 6 — VirusTotal Integration (Week 7)
- [ ] API client with rate limiting and caching
- [ ] Auto-lookup triggers from other modules
- [ ] Manual lookup page
- [ ] Enrichment of existing alerts with VT data

### Phase 7 — Polish & Hardening (Week 8)
- [ ] Desktop notifications (Windows toast / cross-platform)
- [ ] Settings page with live config editing
- [ ] Error handling and recovery
- [ ] Test suite
- [ ] Documentation
- [ ] Package as installable service (optional)

---

## 8. Dependencies

```
# requirements.txt
yara-python>=4.3.0        # YARA rule engine
watchdog>=3.0.0            # Filesystem monitoring
psutil>=5.9.0              # Process and network enumeration
flask>=3.0.0               # Web dashboard
requests>=2.31.0           # HTTP client (VT API, threat feeds)
pyyaml>=6.0.0              # Configuration
apscheduler>=3.10.0        # Task scheduling
geoip2>=4.7.0              # GeoIP lookups
python-Levenshtein>=0.21.0 # String similarity for name-spoof detection
plyer>=2.1.0               # Cross-platform desktop notifications
rich>=13.0.0               # Terminal output formatting
```

---

## 9. Security Considerations

- **API key storage** — VT API key stored as environment variable, never in config file
- **Dashboard binding** — Flask binds to `127.0.0.1` only (not `0.0.0.0`)
- **Database encryption** — Consider SQLCipher for sensitive cached data
- **Log rotation** — Prevent unbounded log growth
- **Self-protection** — Monitor Sentinel's own files for tampering
- **Privilege model** — Runs as standard user; elevated access only if explicitly needed for specific monitors (e.g., packet capture)

---

## 10. Future Enhancements

- **Quarantine system** — Move flagged files to isolated directory with restricted permissions
- **Email attachment scanning** — Monitor Outlook/Thunderbird download paths
- **Browser extension integration** — Scan downloads before they complete
- **Machine learning module** — Train a simple classifier on file features (entropy, imports, section names)
- **Sysmon integration** — Consume Windows Sysmon events for richer process telemetry
- **MITRE ATT&CK mapping** — Tag alerts with ATT&CK technique IDs
- **REST API** — Expose Sentinel data for integration with other tools
- **Multi-machine aggregation** — Central dashboard for multiple Sentinel instances
