# DarkWatch Web Interface - Organized Structure

## ✅ Organization Complete!

The web files have been reorganized into a clean structure.

---

## 📁 New Directory Structure

```
darkweb_threat_tool/
│
├── main.py                    # CLI entry point
├── start_web.py               # Web server launcher
├── WEB_STRUCTURE.md           # This file
│
├── web/                       # Web interface package
│   ├── __init__.py           # Package init
│   ├── app.py                # Main Flask app (all routes)
│   ├── README.md             # Web interface docs
│   │
│   ├── static/               # Static assets
│   │   ├── css/             # Stylesheets (future)
│   │   └── js/              # JavaScript (future)
│   │
│   └── templates/            # HTML templates
│       ├── base.html         # Base layout
│       ├── index.html        # Dashboard
│       ├── scan.html         # File scanner
│       ├── onion.html        # Onion analyzer
│       ├── reports.html      # Reports
│       ├── config.html       # Settings
│       ├── test.html         # API test
│       └── simple_test.html  # Simple test
│
├── core/                      # Core modules (unchanged)
│   ├── __init__.py
│   ├── banner.py
│   ├── config.py
│   ├── file_analyzer.py
│   ├── logger.py
│   ├── monitor.py
│   ├── onion_analyzer.py
│   └── reporter.py
│
└── templates/                 # OLD (can be removed)
    └── (backup of HTML files)
```

---

## 🚀 How to Start

### Method 1: Via main.py (Recommended)
```bash
python main.py web
python main.py web --port 8080
python main.py web --host 0.0.0.0 --port 8080
```

### Method 2: Direct launcher
```bash
python start_web.py
python start_web.py --port 8080
```

### Method 3: As module
```bash
python -m web.app --port 5000
```

---

## 🔧 What Changed

| Before | After |
|--------|-------|
| `web_server.py` in root | `web/app.py` in package |
| Templates in `/templates` | Templates in `/web/templates` |
| Single file | Organized package |
| No documentation | `web/README.md` added |

---

## 📋 Files Removed/Renamed

- `web_server.py` → `web_server.py.backup` (backup)
- Old `templates/` → Keep for now, or delete after testing

---

## ✅ Testing

1. Start the server:
   ```bash
   python start_web.py --port 5050
   ```

2. Open browser:
   ```
   http://127.0.0.1:5050
   ```

3. All features should work:
   - Dashboard
   - File Scan
   - Onion Analysis
   - Reports
   - Monitor
   - Settings

---

## 🎉 Benefits of New Structure

1. **Cleaner**: Web code separated from CLI
2. **Maintainable**: Easier to find and modify
3. **Scalable**: Easy to add new routes/templates
4. **Professional**: Follows Python package conventions
5. **Documented**: README explains structure

---

## 🧹 Cleanup (Optional)

After confirming everything works, you can remove:

```bash
# Remove old templates (backup exists)
rm -rf templates/

# Remove backup
rm web_server.py.backup
```

---

## 📖 Next Steps

1. Test the web interface
2. Confirm all features work
3. (Optional) Clean up old files
4. Continue using as normal!
