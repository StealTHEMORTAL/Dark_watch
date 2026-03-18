# DarkWatch Web Interface - Setup Guide

## ✅ Status: READY TO USE

The web interface has been created and tested. All backend functions are working.

---

## 🚀 Quick Start (3 Steps)

### Step 1: Install Flask
```bash
pip install flask flask-cors
```

Or if using the installer:
```bash
python install.py
```

### Step 2: Start Web Server
```bash
python main.py web
```

### Step 3: Open Browser
Go to: **http://127.0.0.1:5000**

---

## 📁 What Was Created

| File | Purpose |
|------|---------|
| `web_server.py` | Flask web server with REST API |
| `templates/base.html` | Base layout (dark theme) |
| `templates/index.html` | Dashboard with stats |
| `templates/scan.html` | File upload & scan |
| `templates/onion.html` | .onion site analyzer |
| `templates/reports.html` | Reports & PDF export |
| `templates/config.html` | Settings configuration |
| `templates/test.html` | API test/debug page |

---

## 🔧 Available Commands

```bash
# Start web server (default port 5000)
python main.py web

# Custom port
python main.py web --port 8080

# External access
python main.py web --host 0.0.0.0 --port 8080

# Debug mode
python main.py web --debug

# Direct start
python web_server.py --port 5000
```

---

## 🌐 Web Interface Features

| Feature | Web UI | CLI Equivalent |
|---------|--------|----------------|
| **Dashboard** | Real-time stats & activity | `main.py dashboard` |
| **File Scan** | Drag & drop upload | `main.py scan file.exe` |
| **.onion Analysis** | Form input + live output | `main.py onion url` |
| **Reports** | Interactive + PDF export | `main.py report` |
| **Configuration** | Form-based settings | `main.py config` |
| **Monitor Control** | Start/Stop buttons | `main.py monitor` |

---

## 🔌 REST API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System status & stats |
| `/api/scan` | POST | Upload & scan file |
| `/api/onion` | POST | Analyze .onion URL |
| `/api/logs` | GET | Recent scan logs |
| `/api/reports` | GET | Report statistics |
| `/api/reports/export` | POST | Export PDF |
| `/api/config` | GET/POST | Get/update settings |
| `/api/monitor/*` | POST | Control file monitor |

---

## 🧪 Testing

### Built-in Test Page
Visit: **http://127.0.0.1:5000/test**

This page lets you:
- Test API endpoints individually
- Debug connection issues
- Verify file uploads work

### Command Line Test
```bash
# Test status endpoint
curl http://127.0.0.1:5000/api/status

# Test file scan
curl -X POST -F "file=@main.py" http://127.0.0.1:5000/api/scan
```

---

## ❗ Troubleshooting

### "Buttons don't work" / "Nothing happens"

**Check 1: Is server running?**
```bash
# Look for this output:
#  * Running on http://127.0.0.1:5000
```

**Check 2: Browser console (F12)**
- Any red error messages?
- Network tab showing 404/500 errors?

**Check 3: Go to /test page**
- http://127.0.0.1:5000/test
- Click "Test /api/status"
- If it fails, server isn't responding

### "Flask not installed"
```bash
pip install flask flask-cors werkzeug
```

### "Network error" when scanning
- Check terminal for Python traceback
- Ensure `uploads/` directory exists
- Try with a small text file first

---

## 🎨 Web Interface Preview

```
┌─────────────────────────────────────────────────────────────┐
│  🛡️ DarkWatch                    [● System Online]          │
├─────────────────────────────────────────────────────────────┤
│  📊 Dashboard | 🔍 File Scan | 🧅 Onion | 📋 Reports | ⚙️   │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  📊 Scan Statistics                                         │
│  ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐               │
│  │  156   │ │  142   │ │   14   │ │    2   │               │
│  │ Total  │ │ Clean  │ │Threats │ │Critical│               │
│  └────────┘ └────────┘ └────────┘ └────────┘               │
│                                                             │
│  ⚡ Quick Actions                                           │
│  [🔍 Scan a File] [👁️ Start Monitor] [📋 View Reports]      │
│                                                             │
└─────────────────────────────────────────────────────────────┘
```

---

## 🔗 URLs When Running

| URL | Page |
|-----|------|
| `/` | Dashboard |
| `/scan` | File Scan |
| `/onion` | Onion Analysis |
| `/reports` | Reports |
| `/config` | Configuration |
| `/test` | API Test/Debug |
| `/api/*` | REST API endpoints |

---

## ✅ Verification Checklist

- [ ] Flask installed: `pip install flask flask-cors`
- [ ] Server starts without errors
- [ ] Can access http://127.0.0.1:5000
- [ ] Dashboard shows stats
- [ ] File upload works
- [ ] Scan results display
- [ ] /test page passes all tests

---

## 💡 Tips

1. **Use the test page first**: `/test` helps identify issues quickly
2. **Check browser console**: F12 → Console for JavaScript errors
3. **Check server terminal**: For Python traceback errors
4. **Start with small files**: Test with a text file before large executables
5. **Same config as CLI**: Web and CLI share `config.json`

---

## 🆘 Still Not Working?

1. Test core functions: `python test_web_api.py`
2. Check Flask install: `python -c "import flask; print(flask.__version__)"`
3. Run with debug: `python main.py web --debug`
4. Check logs in `logs/darkwatch.log`
