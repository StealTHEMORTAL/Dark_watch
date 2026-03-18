#!/usr/bin/env python3
"""
DarkWatch Web Server - Organized Version
REST API + Web UI for threat analysis.
"""

import os
import sys
import json
import uuid
import threading
import time
from datetime import datetime
from pathlib import Path

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, request, jsonify, render_template, send_file, abort
from flask_cors import CORS
from werkzeug.utils import secure_filename

from core.banner import Colors
from core.config import load_config, save_config
from core.file_analyzer import file_hash, get_file_magic, get_entropy
from core.logger import get_recent_logs, log_event
from core.reporter import compute_stats, export_pdf

# Global state
_task_status = {}
_scan_results = {}
_monitor_running = False
_monitor_thread = None
_monitor_stop_event = None


def create_app():
    """Create and configure Flask app."""
    app = Flask(__name__, 
                template_folder='templates',
                static_folder='static')
    app.config['SECRET_KEY'] = 'darkwatch-secret-key-change-in-production'
    app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024
    CORS(app)
    
    # Create directories
    for d in ['./uploads', './reports', './logs', './quarantine']:
        os.makedirs(d, exist_ok=True)
    
    # Register routes
    _register_routes(app)
    
    return app


def _register_routes(app):
    """Register all routes."""
    
    # ========== HTML PAGES ==========
    
    @app.route('/')
    def index():
        return render_template('index.html')
    
    @app.route('/scan')
    def scan_page():
        return render_template('scan.html')
    
    @app.route('/onion')
    def onion_page():
        return render_template('onion.html')
    
    @app.route('/reports')
    def reports_page():
        return render_template('reports.html')
    
    @app.route('/config')
    def config_page():
        return render_template('config.html')
    
    @app.route('/test')
    def test_page():
        return render_template('test.html')
    
    @app.route('/simple')
    def simple_test_page():
        return render_template('simple_test.html')
    
    # ========== API ENDPOINTS ==========
    
    @app.route('/api/status')
    def api_status():
        """Get system status."""
        try:
            cfg = load_config()
            logs = get_recent_logs(100)
            stats = compute_stats(logs)
            
            return jsonify({
                'status': 'online',
                'version': '1.0.0',
                'time': datetime.now().isoformat(),
                'monitor_running': _monitor_running,
                'config': {
                    'watch_directory': cfg.get('watch_directory', '/home/daffyduck/Downloads/'),
                    'yara_fast_mode': cfg.get('yara_fast_mode', True),
                    'auto_quarantine': cfg.get('auto_quarantine', False),
                },
                'stats': stats
            })
        except Exception as e:
            return jsonify({'status': 'error', 'error': str(e)}), 500
    
    @app.route('/api/scan', methods=['POST'])
    def api_scan():
        """Scan uploaded file."""
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'Empty filename'}), 400
        
        try:
            filename = secure_filename(file.filename)
            timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
            saved_name = f"{timestamp}_{filename}"
            filepath = os.path.join('./uploads', saved_name)
            file.save(filepath)
            
            use_vt = request.form.get('virustotal', 'false').lower() == 'true'
            result = _scan_file(filepath, filename, use_vt)
            
            return jsonify({
                'success': True,
                'filename': filename,
                'scan_time': datetime.now().isoformat(),
                'result': result
            })
        except Exception as e:
            import traceback
            traceback.print_exc()
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/onion', methods=['POST'])
    def api_onion():
        """Analyze .onion site."""
        data = request.get_json()
        if not data or 'url' not in data:
            return jsonify({'error': 'URL required'}), 400
        
        url = data['url']
        tor_port = data.get('tor_port', 9050)
        
        task_id = str(uuid.uuid4())
        _task_status[task_id] = {
            'status': 'pending',
            'type': 'onion_scan',
            'url': url,
            'created_at': datetime.now().isoformat()
        }
        
        def do_onion_scan():
            _task_status[task_id]['status'] = 'running'
            
            try:
                import socket
                try:
                    s = socket.socket()
                    s.settimeout(2)
                    s.connect(("127.0.0.1", tor_port))
                    s.close()
                except Exception:
                    _task_status[task_id]['status'] = 'error'
                    _task_status[task_id]['error'] = f'Tor not running on port {tor_port}'
                    return
                
                from core.onion_analyzer import analyze_onion
                import io
                import contextlib
                
                buffer = io.StringIO()
                with contextlib.redirect_stdout(buffer):
                    try:
                        analyze_onion(url, tor_port=tor_port)
                        output = buffer.getvalue()
                        
                        _task_status[task_id]['status'] = 'complete'
                        _task_status[task_id]['result'] = {
                            'success': True,
                            'output': output,
                            'url': url,
                            'completed_at': datetime.now().isoformat()
                        }
                    except Exception as inner_e:
                        output = buffer.getvalue()
                        _task_status[task_id]['status'] = 'error'
                        _task_status[task_id]['error'] = str(inner_e)
                        _task_status[task_id]['partial_output'] = output
            except Exception as e:
                _task_status[task_id]['status'] = 'error'
                _task_status[task_id]['error'] = str(e)
        
        thread = threading.Thread(target=do_onion_scan)
        thread.daemon = True
        thread.start()
        
        return jsonify({
            'success': True,
            'task_id': task_id,
            'message': 'Onion analysis started'
        })
    
    @app.route('/api/tasks/<task_id>')
    def api_task_status(task_id):
        if task_id not in _task_status:
            return jsonify({'error': 'Task not found'}), 404
        return jsonify(_task_status[task_id])
    
    @app.route('/api/logs')
    def api_logs():
        try:
            limit = request.args.get('limit', 50, type=int)
            logs = get_recent_logs(limit)
            return jsonify({'logs': logs, 'count': len(logs)})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/reports')
    def api_reports():
        try:
            report_type = request.args.get('type', 'summary')
            logs = get_recent_logs(200)
            stats = compute_stats(logs)
            
            result = {
                'generated_at': datetime.now().isoformat(),
                'type': report_type,
                'stats': stats
            }
            
            if report_type == 'full':
                result['events'] = logs[-50:]
            
            return jsonify(result)
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/reports/export', methods=['POST'])
    def api_export():
        try:
            data = request.get_json() or {}
            output_path = data.get('output', './reports/threat_report.pdf')
            
            if not output_path.endswith('.pdf'):
                output_path += '.pdf'
            
            logs = get_recent_logs(200)
            stats = compute_stats(logs)
            
            export_pdf(logs, stats, output_path)
            
            return jsonify({
                'success': True,
                'path': output_path,
                'download_url': f'/api/download?file={output_path}'
            })
        except Exception as e:
            import traceback
            traceback.print_exc()
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/download')
    def api_download():
        filepath = request.args.get('file', '')
        if not filepath or not os.path.exists(filepath):
            abort(404)
        
        real_path = os.path.realpath(filepath)
        allowed_dirs = ['./reports', './logs', './uploads']
        if not any(real_path.startswith(os.path.realpath(d)) for d in allowed_dirs):
            abort(403)
        
        return send_file(filepath, as_attachment=True)
    
    @app.route('/api/config')
    def api_config_get():
        try:
            cfg = load_config()
            safe = {}
            for k, v in cfg.items():
                if any(s in k.lower() for s in ['key', 'pass', 'secret', 'token']):
                    safe[k] = '***' if v else ''
                else:
                    safe[k] = v
            return jsonify(safe)
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/config', methods=['POST'])
    def api_config_set():
        try:
            data = request.get_json()
            if not data:
                return jsonify({'error': 'No data provided'}), 400
            
            cfg = load_config()
            updated = []
            
            for key, value in data.items():
                if key in cfg:
                    original = cfg[key]
                    if isinstance(original, bool):
                        value = str(value).lower() in ('true', '1', 'yes', 'on')
                    elif isinstance(original, int):
                        try:
                            value = int(value)
                        except ValueError:
                            continue
                    cfg[key] = value
                    updated.append(key)
            
            save_config(cfg)
            return jsonify({'success': True, 'updated': updated})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/monitor/start', methods=['POST'])
    def api_monitor_start():
        global _monitor_thread, _monitor_running, _monitor_stop_event
        
        if _monitor_running and _monitor_thread and _monitor_thread.is_alive():
            return jsonify({'error': 'Monitor already running'}), 400
        
        try:
            data = request.get_json() or {}
            cfg = load_config()
            watch_dir = data.get('directory', cfg.get('watch_directory', '/home/daffyduck/Downloads/'))
            interval = data.get('interval', cfg.get('scan_interval_seconds', 5))
            
            os.makedirs(watch_dir, exist_ok=True)
            
            _monitor_stop_event = threading.Event()
            _monitor_running = True
            
            def monitor_loop():
                global _monitor_running
                
                print(f"[MONITOR] Starting monitor on: {watch_dir}")
                log_event("MONITOR_START", "INFO", watch_dir, {"interval": interval})
                
                known_files = set()
                try:
                    for root, dirs, files in os.walk(watch_dir):
                        for f in files:
                            filepath = os.path.join(root, f)
                            if not f.startswith('.') and not f.endswith(('.tmp', '.part', '.crdownload')):
                                known_files.add(filepath)
                except Exception as e:
                    print(f"[MONITOR] Error scanning initial files: {e}")
                
                print(f"[MONITOR] Tracking {len(known_files)} existing files")
                
                while not _monitor_stop_event.is_set():
                    try:
                        current_files = set()
                        for root, dirs, files in os.walk(watch_dir):
                            for f in files:
                                filepath = os.path.join(root, f)
                                if not f.startswith('.') and not f.endswith(('.tmp', '.part', '.crdownload')):
                                    current_files.add(filepath)
                        
                        new_files = current_files - known_files
                        
                        for filepath in new_files:
                            if _monitor_stop_event.is_set():
                                break
                            
                            filename = os.path.basename(filepath)
                            print(f"[MONITOR] New file detected: {filename}")
                            
                            time.sleep(2)
                            
                            try:
                                result = _scan_file(filepath, filename, use_vt=False)
                                print(f"[MONITOR] Scan complete: {filename} -> {result['severity']}")
                                
                                if result['severity'] in ['CRITICAL', 'HIGH'] and cfg.get('auto_quarantine'):
                                    quarantine_dir = cfg.get('quarantine_dir', './quarantine')
                                    os.makedirs(quarantine_dir, exist_ok=True)
                                    quarantine_path = os.path.join(quarantine_dir, filename)
                                    try:
                                        import shutil
                                        shutil.move(filepath, quarantine_path)
                                        print(f"[MONITOR] Quarantined: {filename}")
                                        log_event("QUARANTINE", result['severity'], filepath, {"result": result})
                                    except Exception as e:
                                        print(f"[MONITOR] Quarantine failed: {e}")
                            except Exception as e:
                                print(f"[MONITOR] Scan error: {e}")
                        
                        known_files = current_files
                        
                        for _ in range(interval):
                            if _monitor_stop_event.is_set():
                                break
                            time.sleep(1)
                    except Exception as e:
                        print(f"[MONITOR] Error in monitor loop: {e}")
                        time.sleep(5)
                
                _monitor_running = False
                log_event("MONITOR_STOP", "INFO", watch_dir, {})
                print(f"[MONITOR] Monitor stopped")
            
            _monitor_thread = threading.Thread(target=monitor_loop)
            _monitor_thread.daemon = True
            _monitor_thread.start()
            
            return jsonify({
                'success': True,
                'message': f'Monitor started on {watch_dir}',
                'watch_directory': watch_dir,
                'interval': interval
            })
        except Exception as e:
            import traceback
            traceback.print_exc()
            _monitor_running = False
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/monitor/stop', methods=['POST'])
    def api_monitor_stop():
        global _monitor_running, _monitor_stop_event
        
        if not _monitor_running:
            return jsonify({'error': 'Monitor not running'}), 400
        
        try:
            if _monitor_stop_event:
                _monitor_stop_event.set()
            _monitor_running = False
            return jsonify({'success': True, 'message': 'Monitor stopping...'})
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    @app.route('/api/monitor/status')
    def api_monitor_status():
        global _monitor_running, _monitor_thread
        
        cfg = load_config()
        is_running = _monitor_running and (_monitor_thread is not None and _monitor_thread.is_alive())
        
        watch_dir = cfg.get('watch_directory', '/home/daffyduck/Downloads/')
        file_count = 0
        try:
            if os.path.exists(watch_dir):
                for root, dirs, files in os.walk(watch_dir):
                    file_count += len([f for f in files if not f.startswith('.')])
        except:
            pass
        
        return jsonify({
            'running': is_running,
            'thread_alive': _monitor_thread.is_alive() if _monitor_thread else False,
            'watch_directory': watch_dir,
            'file_count': file_count
        })
    
    @app.route('/api/monitor/logs')
    def api_monitor_logs():
        try:
            logs = get_recent_logs(50)
            cfg = load_config()
            watch_dir = cfg.get('watch_directory', '/home/daffyduck/Downloads/')
            
            monitor_logs = []
            for log in logs:
                event_type = log.get('event_type', '')
                target = log.get('target', '')
                
                if event_type in ['MONITOR_START', 'MONITOR_STOP', 'QUARANTINE']:
                    monitor_logs.append(log)
                elif event_type == 'FILE_SCAN' and watch_dir in target:
                    monitor_logs.append(log)
            
            return jsonify({
                'logs': monitor_logs,
                'count': len(monitor_logs),
                'watch_directory': watch_dir
            })
        except Exception as e:
            return jsonify({'error': str(e)}), 500
    
    # Error handlers
    @app.errorhandler(404)
    def not_found(e):
        return jsonify({'error': 'Not found'}), 404
    
    @app.errorhandler(500)
    def internal_error(e):
        return jsonify({'error': 'Internal server error'}), 500


def _scan_file(filepath, original_filename, use_vt=False):
    """Scan a file and return results."""
    result = {
        'file': original_filename,
        'size': os.path.getsize(filepath),
        'size_formatted': _format_bytes(os.path.getsize(filepath)),
        'hashes': {},
        'file_type': 'Unknown',
        'entropy': 0.0,
        'threats': [],
        'severity': 'CLEAN',
        'yara_matches': [],
        'virustotal': None
    }
    
    try:
        hashes = file_hash(filepath)
        result['hashes'] = hashes
    except Exception as e:
        result['hashes'] = {'md5': 'error', 'sha1': 'error', 'sha256': 'error'}
    
    try:
        result['file_type'] = get_file_magic(filepath)
    except Exception as e:
        result['file_type'] = 'Unknown'
    
    try:
        result['entropy'] = get_entropy(filepath)
        if result['entropy'] > 7.2:
            result['threats'].append({
                'level': 'MEDIUM',
                'message': f"High entropy ({result['entropy']:.4f}) — likely packed/encrypted"
            })
            result['severity'] = 'MEDIUM'
    except Exception as e:
        pass
    
    try:
        from core.file_analyzer import yara_scan
        cfg = load_config()
        yara_matches = yara_scan(filepath, file_hash=result['hashes'].get('sha256', ''), 
                                 fast_mode=cfg.get('yara_fast_mode', True))
        
        result['yara_matches'] = yara_matches
        if yara_matches:
            for match in yara_matches:
                result['threats'].append({'level': 'CRITICAL', 'message': f'YARA: {match}'})
            result['severity'] = 'CRITICAL'
    except Exception as e:
        pass
    
    if use_vt and result['hashes'].get('sha256'):
        try:
            from core.file_analyzer import check_virustotal
            vt_result = check_virustotal(result['hashes']['sha256'])
            result['virustotal'] = vt_result
            
            if 'error' not in vt_result:
                mal = vt_result.get('malicious', 0)
                if mal > 0:
                    level = 'CRITICAL' if mal > 5 else 'HIGH'
                    result['threats'].append({
                        'level': level,
                        'message': f"VirusTotal: {mal}/{vt_result.get('total_engines', 0)} detections"
                    })
                    if level == 'CRITICAL' or result['severity'] != 'CRITICAL':
                        result['severity'] = level
        except Exception as e:
            result['virustotal'] = {'error': str(e)}
    
    try:
        log_event('FILE_SCAN', result['severity'], filepath, {
            'hashes': result['hashes'],
            'file_type': result['file_type'],
            'entropy': result['entropy'],
            'yara_matches': result['yara_matches'],
            'threats': result['threats']
        })
    except Exception as e:
        pass
    
    return result


def _format_bytes(bytes_val):
    if bytes_val == 0:
        return '0 Bytes'
    k = 1024
    sizes = ['Bytes', 'KB', 'MB', 'GB']
    i = int(bytes_val // k) if bytes_val < k else int(bytes_val).bit_length() // 10
    i = min(i, len(sizes) - 1)
    return f"{bytes_val / (k ** i):.2f} {sizes[i]}"


def run_web_server(host='127.0.0.1', port=5000, debug=False):
    """Run the web server."""
    app = create_app()
    
    print(f"""
{'='*60}
  DARKWATCH WEB SERVER
{'='*60}
  
  Starting web interface...
  
  URL: http://{host}:{port}
  API: http://{host}:{port}/api/
  
  Press Ctrl+C to stop
{'='*60}
""")
    
    app.run(host=host, port=port, debug=debug, threaded=True)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5000)
    parser.add_argument('--debug', action='store_true')
    args = parser.parse_args()
    
    run_web_server(args.host, args.port, args.debug)
