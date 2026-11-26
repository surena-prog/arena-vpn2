#!/usr/bin/env python3
"""Serve the standalone Shroudly UI preview without Android dependencies."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import os

ROOT = Path(__file__).resolve().parent.parent

class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

    def do_GET(self):
        if self.path == '/':
            self.send_response(302)
            self.send_header('Location', '/shroudly-studio/')
            self.end_headers()
            return
        super().do_GET()

if __name__ == '__main__':
    port = int(os.environ.get('PORT', '4173'))
    ThreadingHTTPServer(('0.0.0.0', port), Handler).serve_forever()
