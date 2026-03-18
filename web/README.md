# DarkWatch Web Interface

Organized Flask-based web interface for DarkWatch threat analysis tool.

## Directory Structure

```
web/
├── __init__.py          # Package initialization
├── app.py               # Main Flask application
├── README.md            # This file
├── static/              # Static assets
│   ├── css/             # Stylesheets
│   └── js/              # JavaScript files
└── templates/           # HTML templates
    ├── base.html        # Base layout
    ├── index.html       # Dashboard
    ├── scan.html        # File scanner
    ├── onion.html       # Onion analyzer
    ├── reports.html     # Reports page
    ├── config.html      # Settings
    ├── test.html        # API test page
    └── simple_test.html # Simple test
```

## Quick Start

### Option 1: Via main.py (Recommended)
```bash
python main.py web              # Default port 5000
python main.py web --port 8080  # Custom port
```

### Option 2: Direct launch
```bash
python start_web.py              # Default port 5000
python start_web.py --port 8080  # Custom port
```

### Option 3: As module
```bash
python -m web.app --port 5000
```

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System status & stats |
| `/api/scan` | POST | Upload & scan file |
| `/api/onion` | POST | Analyze .onion URL |
| `/api/logs` | GET | Get recent logs |
| `/api/reports` | GET | Get report data |
| `/api/reports/export` | POST | Export PDF |
| `/api/config` | GET/POST | Get/update config |
| `/api/monitor/start` | POST | Start file monitor |
| `/api/monitor/stop` | POST | Stop file monitor |
| `/api/monitor/status` | GET | Monitor status |
| `/api/monitor/logs` | GET | Monitor activity logs |

## Configuration

The web interface uses the same `config.json` as the CLI. Key settings:

- `watch_directory`: Directory to monitor (default: `/home/daffyduck/Downloads/`)
- `scan_interval_seconds`: Monitor poll interval (default: 5)
- `yara_fast_mode`: Fast YARA scanning (default: true)
- `auto_quarantine`: Auto-move threats (default: false)

## Features

- **Dashboard**: Real-time stats, system status, monitor activity
- **File Scanner**: Drag & drop upload, YARA scanning, VirusTotal
- **Onion Analyzer**: .onion site analysis via Tor
- **Reports**: Statistics, PDF export, event history
- **Settings**: Web-based configuration management
- **24/7 Monitor**: Auto-detect and scan new files

## Development

To add new routes:
1. Add route function in `app.py` under `_register_routes()`
2. Create template in `templates/`
3. Add static files to `static/css/` or `static/js/` if needed

## Troubleshooting

**Port already in use:**
```bash
# Find and kill process
lsof -ti:5000 | xargs kill -9
# Or use different port
python start_web.py --port 8080
```

**Templates not found:**
Make sure you're running from the project root directory.

**Import errors:**
```bash
pip install flask flask-cors
```
