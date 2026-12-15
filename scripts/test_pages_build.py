#!/usr/bin/env python3
"""Pages build tests; no network, browser or Android device required."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

BUILDER = Path(__file__).with_name("build_pages.py")


class PagesBuildTests(unittest.TestCase):
    def test_bilingual_navigation_and_static_assets(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            out = Path(temp) / "site"
            for lang in ("fa", "en"):
                (root / "user-guide" / lang).mkdir(parents=True)
                (root / "user-guide" / lang / "README.md").write_text(
                    "# راهنما\n\n[Next](./01-install.md#hello)\n\n"
                    "[External](https://example.com/file.md)\n\n<div align=\"center\">\n\n"
                    "| A | B |\n|---|---|\n| [Next](./01-install.md#hello) | 2 |\n\n</div>\n",
                    encoding="utf-8",
                )
                (root / "user-guide" / lang / "01-install.md").write_text(
                    "# Hello\n\n```text\nexample.md\n```\n", encoding="utf-8"
                )
            for name in ("05-engines.md", "13-troubleshooting.md"):
                (root / "user-guide" / "fa" / name).write_text("# Chapter", encoding="utf-8")
            (root / "docs").mkdir()
            (root / "docs" / "verification-and-field-method-fa.md").write_text("# Verification", encoding="utf-8")
            (root / "user-guide" / "image.png").write_bytes(b"example")
            (root / "README.md").write_text("# Root\n", encoding="utf-8")
            (root / "PRIVACY.md").write_text("# Privacy\n", encoding="utf-8")
            proc = subprocess.run([sys.executable, str(BUILDER), "--root", str(root), "--output", str(out)],
                                  capture_output=True, text=True)
            self.assertEqual(0, proc.returncode, proc.stderr)
            landing = (out / "index.html").read_text(encoding="utf-8")
            self.assertIn('user-guide/fa/README.html', landing)
            self.assertIn('user-guide/en/README.html', landing)
            self.assertIn('class="landing-hero"', landing)
            self.assertIn('راهنمای شروع', landing)
            for lang in ("fa", "en"):
                page = (out / "user-guide" / lang / "README.html").read_text(encoding="utf-8")
                chapter = (out / "user-guide" / lang / "01-install.html").read_text(encoding="utf-8")
                self.assertIn('href="./01-install.html#hello"', page)
                self.assertIn('href="https://example.com/file.md"', page)
                self.assertIn('<table>', page)
                self.assertIn('id="hello"', chapter)
                self.assertIn('example.md', chapter)
                self.assertIn('dir="rtl"' if lang == 'fa' else 'dir="ltr"', page)
                self.assertIn("img-src 'self' data:", page)
                self.assertIn("default-src 'none'", page)
                self.assertIn('class="site-header"', page)
                self.assertIn('class="guide-sidebar"', page)
                self.assertIn('aria-current="page"', page)
                self.assertIn('href="./01-install.html"', page)
                self.assertIn('href="../en/README.html"' if lang == 'fa' else 'href="../fa/README.html"', page)
            verification = (out / "docs" / "verification-and-field-method-fa.html").read_text(encoding="utf-8")
            self.assertIn('lang="fa" dir="rtl"', verification)
            self.assertEqual(b"example", (out / "user-guide" / "image.png").read_bytes())
            self.assertIn('user-guide/fa/README.html', (out / "sitemap.xml").read_text())

    def test_landing_rejects_missing_cards(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            for lang in ("fa", "en"):
                folder = root / "user-guide" / lang
                folder.mkdir(parents=True)
                (folder / "README.md").write_text("# Guide", encoding="utf-8")
            result = subprocess.run([sys.executable, str(BUILDER), "--root", str(root), "--output", str(Path(temp) / "site")],
                                    capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("01-install.html", result.stderr)

    def test_broken_internal_chapter_link_fails_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            for lang in ("fa", "en"):
                folder = root / "user-guide" / lang
                folder.mkdir(parents=True)
                (folder / "README.md").write_text("[broken](./missing.md)", encoding="utf-8")
            result = subprocess.run([sys.executable, str(BUILDER), "--root", str(root), "--output", str(Path(temp) / "site")],
                                    capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)
            self.assertIn("missing.html", result.stderr)

    def test_missing_guide_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            root.mkdir()
            result = subprocess.run([sys.executable, str(BUILDER), "--root", str(root), "--output", str(Path(temp) / "site")],
                                    capture_output=True, text=True)
            self.assertNotEqual(0, result.returncode)


if __name__ == "__main__":
    unittest.main()
