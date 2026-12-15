#!/usr/bin/env python3
"""Render the repository's documentation as a self-contained static Pages site."""
import argparse
import html
import os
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


STYLE = Path(__file__).with_name("pages.css").read_text(encoding="utf-8")
LOGO = '<span class="brand-mark" aria-hidden="true"><svg width="20" height="20" viewBox="0 0 24 24" fill="none"><path d="M12 2.5 20 6v5.8c0 4.4-2.7 7.9-8 10-5.3-2.1-8-5.6-8-10V6l8-3.5Z" stroke="currentColor" stroke-width="1.7"/><path d="m8.2 12 2.5 2.5 5.3-5.3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"/></svg></span><span class="brand-name">ARENA<small>KNOWLEDGE BASE</small></span>'
CSP = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
FA_NAMES = ["خوش‌آمدید", "نصب برنامه", "اولین اتصال", "صفحهٔ خانه", "پروفایل‌ها", "موتورها", "Aether", "Shroudly", "Geph5", "VLESS", "شبکهٔ جهانی", "حریم خصوصی", "ویجت و خودکارسازی", "عیب‌یابی", "پرسش‌های پرتکرار", "واژه‌نامه", "الهامات"]
EN_NAMES = ["Welcome", "Installation", "First connection", "Home screen", "Profiles", "Engines", "Aether", "Shroudly", "Geph5", "VLESS", "Global network", "Privacy", "Widgets & automation", "Troubleshooting", "FAQ", "Glossary", "Inspirations"]


def header(home, guide, other, fa):
    lang_label = "EN" if fa else "فا"
    guide_label = "راهنما" if fa else "Guide"
    download_label = "دریافت برنامه" if fa else "Get the app"
    return f'''<header class="site-header"><div class="header-inner"><a class="brand" href="{home}" aria-label="Arena home">{LOGO}</a><nav class="header-links" aria-label="Main navigation"><a class="optional" href="{guide}">{guide_label}</a><a href="{other}" lang="{'en' if fa else 'fa'}">{lang_label}</a><a class="header-cta" href="https://github.com/surena-prog/arena-vpn2/releases">{download_label} ↗</a></nav></div></header>'''


def page_head(lang, direction, title):
    return f'''<!doctype html><html lang="{lang}" dir="{direction}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="{CSP}"><title>{html.escape(title)} | Arena VPN</title><style>{STYLE}</style></head><body>'''


def guide_sidebar(root, relative, lang):
    folder = root / "user-guide" / lang
    fa = lang == "fa"
    items = [("README.md", "معرفی راهنما" if fa else "Guide overview", "•")]
    for path in sorted(folder.glob("[0-9][0-9]-*.md")):
        index = int(path.name[:2])
        labels = FA_NAMES if fa else EN_NAMES
        label = labels[index] if index < len(labels) else path.stem[3:]
        items.append((path.name, label, f"{index:02}"))
    links = []
    for filename, label, number in items:
        href = "./" + Path(filename).with_suffix(".html").name
        current = ' aria-current="page"' if filename == relative.name else ""
        links.append(f'<a href="{html.escape(href)}"{current}><span class="chapter-num">{number}</span>{html.escape(label)}</a>')
    text = "فصل‌های راهنما" if fa else "GUIDE CHAPTERS"
    back = "← صفحهٔ اصلی" if fa else "← Back to home"
    return f'''<aside class="guide-sidebar"><p class="sidebar-label">{text}</p><nav class="chapter-nav" aria-label="{text}">{"".join(links)}</nav><div class="sidebar-divider"></div><a class="sidebar-home" href="../../index.html">{back}</a></aside>'''


def render(source, relative, root):
    text = source.read_text(encoding="utf-8")
    # The guide wraps Markdown tables in HTML divs. Python-Markdown requires
    # explicit opt-in to parse Markdown inside such blocks.
    text = re.sub(r'<div(?![^>]*\bmarkdown\s*=)([^>]*)>', r'<div markdown="1"\1>', text, flags=re.IGNORECASE)
    body = markdown.markdown(text, extensions=["extra", "toc"],
                             extension_configs={"toc": {"slugify": slugify}})
    body = re.sub(r'href=(["\'])(.*?)\1', rewrite_link, body, flags=re.IGNORECASE)
    is_guide = len(relative.parts) >= 3 and relative.parts[0] == "user-guide" and relative.parts[1] in ("fa", "en")
    fa = "fa" in relative.parts or relative.stem.endswith("-fa")
    lang, direction = ("fa", "rtl") if fa else ("en", "ltr")
    out_parent = relative.with_suffix(".html").parent
    home = os.path.relpath("index.html", out_parent).replace(os.sep, "/")
    if is_guide:
        other_lang = "en" if fa else "fa"
        counterpart = root / "user-guide" / other_lang / relative.name
        other = "../" + other_lang + "/" + (relative.with_suffix(".html").name if counterpart.is_file() else "README.html")
        guide = "./README.html"
        sidebar = guide_sidebar(root, relative, lang)
    else:
        guide = os.path.relpath(f"user-guide/{'fa' if fa else 'en'}/README.html", out_parent).replace(os.sep, "/")
        other = os.path.relpath(f"user-guide/{'en' if fa else 'fa'}/README.html", out_parent).replace(os.sep, "/")
        sidebar = ""
    label = "راهنمای کاربر" if fa else "USER GUIDE"
    crumb = "فهرست راهنما" if fa else "Guide overview"
    title = html.escape(source.stem)
    layout_class = "doc-layout" if sidebar else "doc-layout no-sidebar"
    return (page_head(lang, direction, source.stem) + header(home, guide, other, fa)
            + f'''<div class="{layout_class}">{sidebar}<main class="doc-main"><div class="breadcrumb"><a href="{guide}">{crumb}</a><span>/</span><span>{title}</span></div><article class="article-shell"><div class="eyebrow">{label}</div><div class="article-body">{body}</div></article></main></div><footer class="site-footer"><span>راهنمای Arena VPN</span><span dir="ltr">BUILT FOR OPEN ACCESS · ARENA VPN</span></footer></body></html>''')


def landing():
    return page_head("fa", "rtl", "راهنمای کاربر") + header("index.html", "user-guide/fa/README.html", "user-guide/en/README.html", True) + '''<main class="landing"><section class="landing-hero"><div class="hero-copy"><span class="eyebrow">ARENA VPN / DOCUMENTATION</span><h1>با اطمینان،<br><span>قدم به قدم.</span></h1><p>از اولین نصب تا شناخت موتورها و تنظیمات شبکه؛ راهنمای Arena کنار شماست تا با آگاهی بیشتری مسیر اتصال را پیدا کنید.</p><div class="hero-actions"><a class="button button-primary" href="user-guide/fa/README.html">شروع مطالعه <span aria-hidden="true">↖</span></a><a class="button button-secondary" href="user-guide/en/README.html" lang="en">English guide <span aria-hidden="true">↗</span></a></div></div><div class="hero-visual" aria-hidden="true"><div class="orb"><div class="orb-core"><svg width="42" height="42" viewBox="0 0 24 24" fill="none"><path d="M12 2.5 20 6v5.8c0 4.4-2.7 7.9-8 10-5.3-2.1-8-5.6-8-10V6l8-3.5Z" stroke="currentColor" stroke-width="1.4"/><path d="m8.2 12 2.5 2.5 5.3-5.3" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></div><div class="orb-tag one"><b>THE GUIDE</b>BUILT FOR CLARITY</div><div class="orb-tag two"><b>ARENA VPN</b>OPEN SOURCE</div></div></div></section><section aria-labelledby="start-heading"><div class="section-head"><div><span class="eyebrow">EXPLORE THE DOCS</span><h2 id="start-heading">از کجا شروع کنیم؟</h2></div><span class="section-index">01 — 03</span></div><div class="cards"><a class="card" href="user-guide/fa/01-install.html"><div class="card-top"><span class="card-icon">01</span><span class="card-arrow" aria-hidden="true">↖</span></div><h3>راهنمای شروع</h3><p>نصب، مجوزها و مسیر اولین اتصال را قدم‌به‌قدم مرور کنید.</p></a><a class="card" href="user-guide/fa/05-engines.html"><div class="card-top"><span class="card-icon">02</span><span class="card-arrow" aria-hidden="true">↖</span></div><h3>آشنایی با موتورها</h3><p>با گزینه‌های اتصال و تفاوت مسیرهای موجود بیشتر آشنا شوید.</p></a><a class="card" href="user-guide/fa/13-troubleshooting.html"><div class="card-top"><span class="card-icon">03</span><span class="card-arrow" aria-hidden="true">↖</span></div><h3>راهنمای عیب‌یابی</h3><p>راهکارها و نکته‌های کاربردی برای مشکلات رایج اتصال.</p></a></div><div class="landing-note"><div><strong>امنیت با شفافیت شروع می‌شود.</strong><p>دربارهٔ بررسی نسخه، مدل تهدید و محدودیت‌های آزمایش بخوانید.</p></div><a href="docs/verification-and-field-method-fa.html">مشاهدهٔ روش راستی‌آزمایی ↖</a></div></section></main><footer class="site-footer"><span>راهنمای رسمی کاربران Arena VPN</span><span dir="ltr">DOCUMENTATION · OPEN SOURCE</span></footer></body></html>'''


class LinkCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.links.extend(value for name, value in attrs if name == "href" and value)


def validate_guide_links(output):
    """Ensure local navigation resolves in the generated artifact, not just source."""
    pages = list((output / "user-guide").rglob("*.html")) + [output / "index.html"]
    for page in pages:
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
            destination.write_text(render(source, relative, root), encoding="utf-8")
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
    (output / "index.html").write_text(landing(), encoding="utf-8")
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
