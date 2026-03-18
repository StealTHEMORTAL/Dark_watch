"""
DarkWatch Web Interface
Flask-based web UI for threat analysis.
"""

from .app import create_app, run_web_server

__all__ = ['create_app', 'run_web_server']
