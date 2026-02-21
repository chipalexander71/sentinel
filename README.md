# 🛡️ Sentinel — Local Security Monitor

A lightweight, locally-run supplemental security tool built in Python. Sentinel augments your existing antivirus by providing file scanning, integrity monitoring, process inspection, network surveillance, and automated threat lookups — all from a single application with a local web dashboard.

> **⚠️ Sentinel is a supplemental tool.** It does not replace commercial antivirus software. It provides additional visibility and detection capabilities that complement your existing security stack.

## Features

| Module | Description | Status |
|--------|-------------|--------|
| **YARA Scanner** | On-demand & scheduled file scanning with community + custom rules | 🔜 Phase 2 |
| **File Integrity Monitor** | Real-time detection of unauthorized file changes via SHA-256 baselines | 🔜 Phase 3 |
| **Process Inspector** | Running process analysis, name-spoof detection, parent-child rule enforcement | 🔜 Phase 4 |
| **Network Monitor** | Connection logging with process attribution, threat intel matching, beaconing detection | 🔜 Phase 5 |
| **VirusTotal Integration** | Automated hash/URL/IP lookups with rate limiting and local caching | 🔜 Phase 6 |
| **Web Dashboard** | Dark-themed local UI with real-time alerts, event timeline, and module controls | ✅ Foundation |

## Architecture

- **Event-driven** — All modules communicate through a central pub/sub event bus
- **SQLite storage** — Zero-config persistent storage for all scan results, baselines, and alerts
- **YAML configuration** — Single config file with environment variable overrides for secrets
- **Tiered alerting** — Info → Log → Desktop notification → Sound → Email based on severity

## Quick Start

```bash
# Clone
git clone https://github.com/chipalexander71/sentinel.git
cd sentinel

# Install dependencies
pip install -r requirements.txt

# Run
python run.py
```

Then open **http://127.0.0.1:5000** in your browser.

### Configuration

Edit `sentinel.yaml` to customize monitored paths, scan schedules, alerting preferences, and more. For the VirusTotal API key, set an environment variable:

```bash
set SENTINEL_VT_API_KEY=your_api_key_here   # Windows
export SENTINEL_VT_API_KEY=your_api_key_here # Linux/macOS
```

## Requirements

- Python 3.11+
- Windows 10/11 (primary), Linux/macOS compatible where possible
- ~50 MB disk space (plus database growth over time)

## Project Structure

```
sentinel/
├── run.py                 # Entry point
├── sentinel.yaml          # Configuration
├── core/                  # Event bus, config, database, alerting, scheduler
├── scanner/               # YARA scanning engine
├── monitor/               # File integrity, process, and network monitors
├── integrations/          # VirusTotal API, threat feed ingestion
├── dashboard/             # Flask web UI (templates, routes, static assets)
├── data/                  # SQLite DB and threat intel (gitignored)
├── logs/                  # Application logs (gitignored)
└── docs/                  # Architecture and design documents
```

## License

MIT
