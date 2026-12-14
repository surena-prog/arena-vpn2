#!/usr/bin/env python3
"""HTTP regression tests for the preview server's asset boundary."""
import http.client
import threading
import unittest
from http.server import ThreadingHTTPServer

from server import Handler


class PreviewServerTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def request(self, path, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path)
            response = conn.getresponse()
            body = response.read()
            return response.status, dict(response.getheaders()), body
        finally:
            conn.close()

    def test_preview_assets_and_cache_headers(self):
        status, headers, _ = self.request("/")
        self.assertEqual(status, 302)
        self.assertEqual(headers["Location"], "/shroudly-studio/")
        for path in ("/shroudly-studio/", "/shroudly-studio/index.html",
                     "/shroudly-studio/style.css?v=1", "/shroudly-studio/app.js?v=1",
                     *(f"/app/src/main/res/font/vazirmatn_{w}.ttf" for w in ("regular", "medium", "bold"))):
            with self.subTest(path=path):
                status, headers, body = self.request(path)
                self.assertEqual(status, 200)
                self.assertTrue(body)
                self.assertIn("no-store", headers["Cache-Control"])
                self.assertEqual(self.request(path, "HEAD")[0], 200)

    def test_repository_and_traversal_are_not_exposed(self):
        for path in ("/.git/config", "/README.md", "/app/", "/shroudly-studio/server.py",
                     "/shroudly-studio/../README.md", "/shroudly-studio/%2e%2e/README.md",
                     "/shroudly-studio//", "/app/src/main/res/font/"):
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    self.assertEqual(self.request(path, method)[0], 404)


if __name__ == "__main__":
    unittest.main()
