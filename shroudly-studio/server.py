#!/usr/bin/env python3
"""Serve only the assets needed by the standalone Shroudly UI preview."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import os

ROOT = Path(__file__).resolve().parent.parent
# Do not expose the repository: it may contain credentials, build artifacts or .git.
ASSETS = {
    "/shroudly-studio/": "shroudly-studio/index.html",
    "/shroudly-studio/index.html": "shroudly-studio/index.html",
    "/shroudly-studio/style.css": "shroudly-studio/style.css",
    "/shroudly-studio/app.js": "shroudly-studio/app.js",
    **{
        f"/app/src/main/res/font/vazirmatn_{weight}.ttf":
            f"app/src/main/res/font/vazirmatn_{weight}.ttf"
        for weight in ("regular", "medium", "bold")
    },
}


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        super().end_headers()

    def send_head(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/shroudly-studio/")
            self.end_headers()
            return None
        asset = ASSETS.get(path)
        if asset is None:
            self.send_error(404, "Not found")
            return None
        # The explicit mapping prevents path traversal and directory listings.
        # Reject symlinks that resolve outside the checkout too.
        if not (ROOT / asset).resolve().is_relative_to(ROOT):
            self.send_error(404, "Not found")
            return None
        self.path = "/" + asset
        return super().send_head()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "4173"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
