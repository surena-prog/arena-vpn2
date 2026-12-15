#!/usr/bin/env python3
"""Render the repository's documentation as a self-contained static Pages site."""
import argparse
import html
import re
import shutil
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

import markdown

SITE_URL = "https://surena-prog.github.io/arena-vpn2/"


def slugify(value, separator):
    """Keep Persian and other Unicode letters in generated heading anchors."""
    value = re.sub(r"[^\w\-\s]", "", value.lower(), flags=re.UNICODE).strip()
    return re.sub(r"[\s]+", separator, value)


def rewrite_link(match):
    quote, original = match.group(1), match.group(2)
    url = urlsplit(html.unescape(original))
    if url.scheme or url.netloc or not url.path.lower().endswith(".md"):
        return match.group(0)
    path = url.path[:-3] + ".html"
    rewritten = urlunsplit((url.scheme, url.netloc, path, url.query, url.fragment))
    return 'href=' + quote + html.escape(rewritten, quote=True) + quote


def render(source, relative):
    text = source.read_text(encoding="utf-8")
    # The guide wraps Markdown tables in HTML divs. Python-Markdown requires
    # explicit opt-in to parse Markdown inside such blocks.
    text = re.sub(r'<div(?![^>]*\bmarkdown\s*=)([^>]*)>', r'<div markdown="1"\1>', text, flags=re.IGNORECASE)
    body = markdown.markdown(text, extensions=["extra", "toc"],
                             extension_configs={"toc": {"slugify": slugify}})
    body = re.sub(r'href=(["\'])(.*?)\1', rewrite_link, body, flags=re.IGNORECASE)
    fa = "fa" in relative.parts
    lang, direction = ("fa", "rtl") if fa else ("en", "ltr")
    title = html.escape(source.stem)
    return f'''<!doctype html>
<html lang="{lang}" dir="{direction}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{title} | Arena VPN</title><style>
body{{font-family:system-ui,sans-serif;line-height:1.75;max-width:78rem;margin:auto;padding:1rem;color:#172033;background:#fafbff;overflow-wrap:anywhere}}
a{{color:#065baa}} pre{{overflow:auto;padding:1rem;background:#eef2f8;direction:ltr;text-align:left}}
code{{background:#eef2f8}} table{{border-collapse:collapse;display:block;overflow-x:auto}}
th,td{{border:1px solid #cbd5e1;padding:.4rem}} img{{max-width:100%;height:auto}}
</style></head><body><main>{body}</main></body></html>'''


class LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.extend(value for name, value in attrs if name == "href" and value)


def validate_guide_links(output):
    """Ensure local navigation resolves in the generated artifact, not just source."""
    for page in (output / "user-guide").rglob("*.html"):
        parser = LinkCollector()
        parser.feed(page.read_text(encoding="utf-8"))
        for link in parser.links:
            url = urlsplit(link)
            if url.scheme or url.netloc or not url.path:
                continue
            target = (output / url.path.lstrip("/") if url.path.startswith("/")
                      else page.parent / unquote(url.path)).resolve()
            if not target.is_relative_to(output) or not target.is_file():
                raise ValueError(f"broken site link in {page.relative_to(output)}: {link}")


def build(root, output):
    for lang in ("fa", "en"):
        if not (root / "user-guide" / lang / "README.md").is_file():
            raise ValueError(f"missing {lang} guide README.md")
    if output.exists():
        raise ValueError(f"output already exists; use an empty new directory: {output}")
    output.mkdir(parents=True)
    files = list(root.glob("*.md"))
    for folder in ("user-guide", "docs"):
        source_dir = root / folder
        if source_dir.exists():
            files.extend(p for p in source_dir.rglob("*") if p.is_file())
    for source in files:
        relative = source.relative_to(root)
        destination = output / relative
        if source.suffix.lower() == ".md":
            destination = destination.with_suffix(".html")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(render(source, relative), encoding="utf-8")
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
    (output / "index.html").write_text('''<!doctype html><html lang="fa" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Arena VPN — راهنمای کاربران</title></head><body><main><h1>Arena VPN</h1>
<p><a href="user-guide/fa/README.html">راهنمای فارسی</a></p>
<p><a href="user-guide/en/README.html">English guide</a></p>
<p><a href="https://github.com/surena-prog/arena-vpn2/releases">Releases</a></p>
</main></body></html>''', encoding="utf-8")
    (output / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}sitemap.xml\n", encoding="utf-8")
    urls = ("", "user-guide/fa/README.html", "user-guide/en/README.html")
    sitemap = '\n'.join(f'  <url><loc>{SITE_URL}{url}</loc></url>' for url in urls)
    (output / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' + sitemap + '\n</urlset>\n', encoding="utf-8")
    for lang in ("fa", "en"):
        target = output / "user-guide" / lang / "README.html"
        if not target.is_file():
            raise ValueError(f"missing rendered guide: {target}")
    validate_guide_links(output)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--output", type=Path, default=Path("_site"))
    args = parser.parse_args()
    build(args.root.resolve(), args.output.resolve())


if __name__ == "__main__":
    main()
