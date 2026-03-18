# DarkWatch Web Interface

## Quick Start

### 1. Install Flask
```bash
pip install flask flask-cors
```

### 2. Start the Web Server
```bash
# Option 1: Via main.py
python main.py web

# Option 2: Direct
python web_server.py

# Custom port
python web_server.py --port 8080

# External access
python web_server.py --host 0.0.0.0 --port 8080
```

### 3. Open Browser
Navigate to: http://127.0.0.1:5000

---

## Troubleshooting

### "Nothing happens when I click buttons"

1. **Check if server is running:**
   - Look at the terminal where you started the server
   - You should see: `Running on http://127.0.0.1:5000`

2. **Check browser console:**
   - Press F12 → Console tab
   - Look for red error messages

3. **Test API endpoints:**
   - Go to http://127.0.0.1:5000/test
   - Click "Test /api/status" button
   - If it fails, the server isn't responding

### "Flask not installed" error

```bash
# Install required packages
pip install flask flask-cors werkzeug

# Or run the installer
python install.py
```

### "Network error" when scanning

1. Check the terminal for Python error messages
2. Make sure `uploads/` directory exists and is writable
3. Test with a small text file first

### File upload not working

1. Check browser console for JavaScript errors
2. Make sure file is under 500MB
3. Try a different browser

---

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/status` | GET | System status & stats |
| `/api/scan` | POST | Upload and scan file |
| `/api/onion` | POST | Analyze .onion URL |
| `/api/logs` | GET | Get recent logs |
| `/api/reports` | GET | Get report data |
| `/api/config` | GET/POST | Get/update config |

---

## Testing

Use the test page to verify everything works:
http://127.0.0.1:5000/test

Or test via curl:
```bash
# Test status
curl http://127.0.0.1:5000/api/status

# Test file scan
curl -X POST -F "file=@test.exe" http://127.0.0.1:5000/api/scan

# Test onion analysis
curl -X POST -H "Content-Type: application/json" \
  -d '{"url": "http://test.onion"}' \
  http://127.0.0.1:5000/api/onion
```
