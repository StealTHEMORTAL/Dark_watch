# 🌑 DarkWatch — Dark Web Threat Analysis Tool (CLI Edition)

A comprehensive Python CLI tool for analyzing dark web threats.
Covers all 5 parts of the blueprint: monitor, file analysis, .onion analysis, reporting, and dashboard.

---

## 📦 Installation

```bash
# 1. Clone / download the project
cd darkweb_threat_tool

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) Set VirusTotal API key
python main.py config --set virustotal_api_key YOUR_KEY_HERE

# 4. (Optional) Set your downloads watch directory
python main.py config --set watch_directory /path/to/tor_downloads
```

---

## 🚀 Commands

### 1. Monitor (24/7 Background Watch)
```bash
# Watch default ./downloads folder
python main.py monitor

# Watch a specific folder with custom poll interval
python main.py monitor --dir /home/user/tor-downloads --interval 5
```

### 2. Scan a File
```bash
# Basic file scan
python main.py scan /path/to/suspicious.exe

# With VirusTotal check
python main.py scan /path/to/file.pdf --vt
```

### 3. Analyze a .onion Site
```bash
# Requires Tor running on port 9050 (default)
python main.py onion http://exampledarksite.onion

# Custom Tor port
python main.py onion http://exampledarksite.onion --tor-port 9150
```

### 4. View Reports
```bash
# Summary report
python main.py report

# Full report with event list
python main.py report --type full

# View raw logs
python main.py report --type logs

# Export summary to PDF
python main.py report --export ./reports/threat_report.pdf
```

### 5. Live Dashboard
```bash
python main.py dashboard
```

### 6. Web Interface
```bash
# Start web interface (default: http://127.0.0.1:5000)
python main.py web

# Custom host/port
python main.py web --host 0.0.0.0 --port 8080

# Debug mode
python main.py web --debug
```

### 7. Configuration
```bash
# Show current config
python main.py config --show

# Set any config value
python main.py config --set auto_quarantine true
python main.py config --set tor_socks_port 9150
python main.py config --set alert_email you@example.com
```

---

## 🔧 Configuration Keys

| Key | Default | Description |
|-----|---------|-------------|
| `watch_directory` | `./downloads` | Directory to monitor |
| `scan_interval_seconds` | `10` | Polling fallback interval |
| `virustotal_api_key` | `` | VirusTotal v3 API key |
| `tor_socks_port` | `9050` | Tor SOCKS5 port |
| `max_file_size_mb` | `100` | Max file size to scan |
| `auto_quarantine` | `false` | Move threats to quarantine |
| `yara_rules_dir` | `./rules` | Directory with .yar files |
| `yara_fast_mode` | `true` | Only scan high-priority YARA rules (faster) |
| `log_file` | `./logs/darkwatch.log` | Log output path |

---

## 🧅 Tor Setup

For `.onion` scanning, Tor must be running:
```bash
# Linux
sudo systemctl start tor

# Or launch Tor Browser (it starts Tor on port 9150)
```

---

## 📁 Project Structure

```
darkweb_threat_tool/
├── main.py                  # CLI entry point
├── web_server.py            # Web server (Flask)
├── requirements.txt
├── config.json              # Auto-created on first run
├── core/
│   ├── banner.py            # Colors and UI
│   ├── config.py            # Config management
│   ├── logger.py            # Structured logging
│   ├── monitor.py           # 24/7 file watcher (Part 1)
│   ├── file_analyzer.py     # File threat engine (Part 2)
│   ├── onion_analyzer.py    # .onion site analyzer (Part 3)
│   ├── reporter.py          # Reports + PDF export (Part 4)
│   └── dashboard.py         # Live CLI dashboard (Part 5)
├── templates/               # HTML templates for web UI
│   ├── base.html
│   ├── index.html
│   ├── scan.html
│   ├── onion.html
│   ├── reports.html
│   └── config.html
├── yara_rules_dir/
│   └── rules/               # YARA rules
├── logs/
│   └── darkwatch.log        # Auto-created
├── reports/                 # Exported PDFs
└── uploads/                 # Uploaded files (web)
```

---

## ⚠️ Legal Disclaimer

This tool is for security research and personal protection only.
Use responsibly. Accessing .onion sites may be illegal in some jurisdictions.
