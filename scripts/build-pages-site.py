#!/usr/bin/env python3
"""Build the Arena VPN documentation site (_site/) — dependency-free.

The Pages workflow used to grow this site inside YAML heredocs, which made
it untestable and let it rot (sitemap URLs pointed at .html pages that were
never generated).  The generator now lives here so the lab can run it:
`python3 scripts/build-pages-site.py --check` builds the site into a temp
directory and fails on any broken link, sitemap drift or invalid JSON-LD.

Everything is Python stdlib on purpose — no pip install anywhere in the
docs pipeline.  The converter supports the Markdown subset the guides
actually use: ATX headings, paragraphs, GFM tables, fenced code (incl.
mermaid), nested ul/ol + task items, blockquotes with GitHub callouts
(`> [!TIP]` …), hr, images, links and inline raw HTML such as <br>.

Published tree (mirrors the repository layout so relative links survive):
    index.html                     landing page (fa, JSON-LD, hero)
    style.css                      shared stylesheet
    robots.txt, sitemap.xml        SEO essentials
    README.html PRIVACY.html       converted root documents (+ raw copies)
    LICENSE CHANGELOG.md           raw legal files
    user-guide/…                   raw guide tree + converted fa (RTL) / en (LTR)
    docs/… roadmap/…               engineering docs, converted in place

Link policy for converted pages (see rewrite_url):
    * mirrored .md target → same path with .html
    * repo file that ships raw in the site (images, LICENSE, …) → kept
    * any other in-repo file → absolute github.com blob URL (never dangles)
    * a target that does not exist in the repo at all → kept and reported
      by --check, because that is a genuine broken link to fix.
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE_URL = "https://surena-prog.github.io/arena-vpn2"
GITHUB_BLOB = "https://github.com/surena-prog/arena-vpn2/blob/main/"

# directories whose .md files are published as .html (tree mirrored 1:1)
MIRROR_MD_DIRS = ("user-guide", "docs", "roadmap")
MIRROR_MD_ROOT = ("README.md", "PRIVACY.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")
# raw file trees copied verbatim into the site
RAW_TREES = ("user-guide", "docs", "roadmap")
RAW_ROOT_FILES = ("README.md", "PRIVACY.md", "CONTRIBUTING.md", "SECURITY.md",
                  "CHANGELOG.md", "LICENSE")


# ── link rewriting ──────────────────────────────────────────────────────────


def _is_mirrored_md(repo_rel: str) -> bool:
    if repo_rel in MIRROR_MD_ROOT:
        return True
    return repo_rel.startswith(MIRROR_MD_DIRS) and repo_rel.endswith(".md")


def _ships_raw(repo_rel: str) -> bool:
    if repo_rel in RAW_ROOT_FILES:
        return True
    return repo_rel.startswith(RAW_TREES)


def rewrite_url(url: str, src_dir: str) -> str:
    """Rewrite a local link for the site (policy documented above).

    Returns a path relative to the *page's own directory* — the generated
    tree mirrors the repo tree 1:1, so repo-relative math is identical."""
    if url.startswith(("http://", "https://", "mailto:", "#", "data:")):
        return url
    if url.startswith("/"):
        return url
    base, _, frag = url.partition("#")
    if not base:
        return url
    frag_suffix = ("#" + frag) if frag else ""
    repo_rel = os.path.normpath(os.path.join(src_dir, base)).replace(os.sep, "/")
    abs_target = os.path.join(ROOT, repo_rel)
    if not os.path.exists(abs_target):
        return url  # genuinely broken — --check reports it

    def rel(target: str) -> str:
        return os.path.relpath(target, src_dir or ".").replace(os.sep, "/")

    if _is_mirrored_md(repo_rel):
        return rel(repo_rel[:-3] + ".html") + frag_suffix
    if _ships_raw(repo_rel):
        return rel(repo_rel) + frag_suffix
    return GITHUB_BLOB + repo_rel + frag_suffix


# ── inline markdown ──────────────────────────────────────────────────────────

_IMG_RE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"([^\"]*)\")?\)")
_LINK_RE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)(?:\s+\"([^\"]*)\")?\)")
_CODE_RE = re.compile(r"`([^`]+)`")
_HTML_RE = re.compile(r"</?[a-zA-Z][^<>]*>")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*|__(.+?)__", re.S)
_ITAL_RE = re.compile(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])|(?<![\w_])_([^_\n]+)_(?![\w_])")
_STRIKE_RE = re.compile(r"~~(.+?)~~", re.S)
_ENT_RE = re.compile(r"&(?!#\d+;|#x[0-9a-fA-F]+;|[a-zA-Z][a-zA-Z0-9]*;)")


def inline_md(s: str, src_dir: str = "") -> str:
    stash: "list[str]" = []

    def keep(m: re.Match) -> str:
        stash.append(m.group(0))
        return f"\x00{len(stash) - 1}\x00"

    s = _CODE_RE.sub(keep, s)
    s = _HTML_RE.sub(keep, s)
    s = _ENT_RE.sub("&amp;", s)
    s = s.replace("<", "&lt;").replace(">", "&gt;")

    def img(m: re.Match) -> str:
        alt, src, title = m.group(1), rewrite_url(m.group(2), src_dir), m.group(3)
        t = f' title="{html.escape(title, quote=True)}"' if title else ""
        return f'<img src="{html.escape(src, quote=True)}" alt="{html.escape(alt, quote=True)}"{t}>'

    def link(m: re.Match) -> str:
        txt, href, title = m.group(1), rewrite_url(m.group(2), src_dir), m.group(3)
        t = f' title="{html.escape(title, quote=True)}"' if title else ""
        return f'<a href="{html.escape(href, quote=True)}"{t}>{inline_md(txt, src_dir)}</a>'

    s = _IMG_RE.sub(img, s)
    s = _LINK_RE.sub(link, s)
    s = _BOLD_RE.sub(lambda m: f"<strong>{m.group(1) or m.group(2)}</strong>", s)
    s = _STRIKE_RE.sub(lambda m: f"<del>{m.group(1)}</del>", s)
    s = _ITAL_RE.sub(lambda m: f"<em>{m.group(1) or m.group(2)}</em>", s)
    for i, raw in enumerate(stash):
        s = s.replace(f"\x00{i}\x00", raw)
    return s


# ── block markdown ──────────────────────────────────────────────────────────

_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_HR_RE = re.compile(r"^\s*(?:-{3,}|\*{3,}|_{3,})\s*$")
_FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([\w+-]*)\s*$")
_ITEM_RE = re.compile(r"^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$")
_TASK_RE = re.compile(r"^\[([ xX])\]\s+(.*)$")
_TABLE_DELIM_RE = re.compile(r"^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$")
_CALLOUT_RE = re.compile(r"^\[!(TIP|NOTE|WARNING|IMPORTANT|CAUTION)\]\s*(.*)$", re.I)

_CALLOUT_LABEL = {
    "TIP": "نکته",
    "NOTE": "توجه",
    "WARNING": "هشدار",
    "IMPORTANT": "مهم",
    "CAUTION": "احتیاط",
}


def _slug(s: str) -> str:
    s = re.sub(r"<[^>]+>", "", s)
    s = re.sub(r"[^\w\u0600-\u06FF\- ]", "", s, flags=re.U).strip().lower()
    return re.sub(r"\s+", "-", s) or "section"


def blocks_to_html(lines: "list[str]", src_dir: str = "") -> str:
    out: "list[str]" = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            i += 1
            continue

        m = _FENCE_RE.match(line)
        if m:
            fence, lang = m.group(1)[0] * 3, m.group(2).lower()
            i += 1
            buf = []
            while i < n and not lines[i].strip().startswith(fence[0] * 3):
                buf.append(lines[i])
                i += 1
            i += 1  # closing fence
            code = "\n".join(buf)
            if lang == "mermaid":
                out.append(f'<div class="mermaid">\n{code}\n</div>')
            else:
                cls = f' class="language-{html.escape(lang)}"' if lang else ""
                out.append(f"<pre><code{cls}>{html.escape(code)}</code></pre>")
            continue

        m = _HEADING_RE.match(line)
        if m:
            level = len(m.group(1))
            inner = inline_md(m.group(2), src_dir)
            out.append(f'<h{level} id="{_slug(m.group(2))}">{inner}</h{level}>')
            i += 1
            continue

        if _HR_RE.match(line):
            out.append("<hr>")
            i += 1
            continue

        if line.lstrip().startswith(">"):
            buf = []
            while i < n and lines[i].lstrip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i]))
                i += 1
            callout = _CALLOUT_RE.match(buf[0].strip()) if buf else None
            if callout:
                kind = callout.group(1).upper()
                rest = [callout.group(2)] + buf[1:] if callout.group(2) else buf[1:]
                label = _CALLOUT_LABEL.get(kind, kind.title())
                inner = blocks_to_html(rest, src_dir) if any(x.strip() for x in rest) else ""
                out.append(f'<blockquote class="callout {kind.lower()}">'
                           f'<p class="callout-title">{label}</p>{inner}</blockquote>')
            else:
                inner = blocks_to_html(buf, src_dir)
                out.append(f"<blockquote>{inner}</blockquote>")
            continue

        if "|" in line and i + 1 < n and _TABLE_DELIM_RE.match(lines[i + 1]) and "|" in lines[i + 1]:
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            aligns = []
            for cell in lines[i + 1].strip().strip("|").split("|"):
                cell = cell.strip()
                if cell.startswith(":") and cell.endswith(":"):
                    aligns.append("center")
                elif cell.endswith(":"):
                    aligns.append("right")
                elif cell.startswith(":"):
                    aligns.append("left")
                else:
                    aligns.append(None)
            i += 2
            rows = []
            while i < n and lines[i].strip() and "|" in lines[i]:
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
                i += 1

            def cell_html(cell: str, idx: int, tag: str) -> str:
                align = aligns[idx] if idx < len(aligns) else None
                style = f' style="text-align:{align}"' if align else ""
                return f"<{tag}{style}>{inline_md(cell, src_dir)}</{tag}>"

            out.append('<div class="table-wrap"><table>')
            out.append("<thead><tr>" + "".join(
                cell_html(c, j, "th") for j, c in enumerate(header)) + "</tr></thead>")
            out.append("<tbody>")
            for row in rows:
                out.append("<tr>" + "".join(
                    cell_html(c, j, "td") for j, c in enumerate(row)) + "</tr>")
            out.append("</tbody></table></div>")
            continue

        m = _ITEM_RE.match(line)
        if m:
            i, html_list = _parse_list(lines, i, src_dir)
            out.append(html_list)
            continue

        # paragraph
        buf = []
        while i < n and lines[i].strip() and not _HEADING_RE.match(lines[i]) \
                and not _FENCE_RE.match(lines[i]) and not _HR_RE.match(lines[i]) \
                and not lines[i].lstrip().startswith(">") and not _ITEM_RE.match(lines[i]) \
                and not ("|" in lines[i] and i + 1 < n and _TABLE_DELIM_RE.match(lines[i + 1])):
            buf.append(lines[i].strip())
            i += 1
        if buf:
            out.append("<p>" + inline_md(" ".join(buf), src_dir) + "</p>")
    return "\n".join(out)


def _parse_list(lines: "list[str]", i: int, src_dir: str = "") -> "tuple[int, str]":
    m = _ITEM_RE.match(lines[i])
    base = len(m.group(1))
    ordered = m.group(2)[0].isdigit()
    items: "list[list[str]]" = []
    n = len(lines)
    while i < n:
        line = lines[i]
        if not line.strip():
            j = i + 1
            if j < n and lines[j].strip():
                nxt = lines[j]
                m2 = _ITEM_RE.match(nxt)
                ind = len(nxt) - len(nxt.lstrip())
                if (m2 and len(m2.group(1)) >= base) or ind > base:
                    if items:
                        items[-1].append("")
                    i += 1
                    continue
            break
        m2 = _ITEM_RE.match(line)
        ind = len(line) - len(line.lstrip())
        if m2 and len(m2.group(1)) == base:
            items.append([m2.group(3)])
            i += 1
        elif items and (ind > base or (m2 and len(m2.group(1)) > base)):
            items[-1].append(line[base + 2:] if len(line) > base + 2 else line.strip())
            i += 1
        else:
            break
    parts = []
    for content in items:
        first = content[0]
        task = _TASK_RE.match(first)
        if task:
            checked = " checked" if task.group(1).lower() == "x" else ""
            content = [task.group(2)] + content[1:]
            body = blocks_to_html(content, src_dir)
            parts.append(f'<li class="task"><input type="checkbox" disabled{checked}> {body}</li>')
        else:
            parts.append("<li>" + blocks_to_html(content, src_dir) + "</li>")
    tag = "ol" if ordered else "ul"
    return i, f"<{tag}>" + "".join(parts) + f"</{tag}>"


# ── page titles ─────────────────────────────────────────────────────────────


def md_title(md_text: str, fallback: str) -> str:
    for line in md_text.splitlines():
        m = _HEADING_RE.match(line)
        if m:
            return re.sub(r"<[^>]+>", "", inline_md(m.group(2))).strip()
    return fallback


# ── templates ───────────────────────────────────────────────────────────────

STYLE = """
:root{--bg:#0B1226;--panel:#0D1426;--line:#22304F;--ink:#E8EEFB;--dim:#93A4C4;
--primary:#38BDF8;--green:#10B981;--amber:#F59E0B;--red:#F43F5E;--purple:#A855F7}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);
font-family:Vazirmatn,Tahoma,"Segoe UI",system-ui,sans-serif;line-height:2}
a{color:var(--primary);text-decoration:none}
a:hover{text-decoration:underline}
.topbar{position:sticky;top:0;z-index:20;background:rgba(11,18,38,.92);
backdrop-filter:blur(8px);border-bottom:1px solid var(--line);padding:.7rem 1.2rem;
display:flex;gap:1.2rem;align-items:center;flex-wrap:wrap}
.topbar .brand{color:#fff;font-weight:800;font-size:1.05rem}
.topbar a{color:var(--dim);font-size:.92rem}
.topbar a:hover{color:#fff}
.wrap{max-width:1180px;margin:0 auto;display:flex;gap:2rem;padding:1.6rem 1.2rem}
.sidebar{width:250px;flex-shrink:0;position:sticky;top:76px;align-self:flex-start;
max-height:calc(100vh - 96px);overflow:auto}
.sidebar h3{font-size:.85rem;color:var(--dim);margin:1.2rem .2rem .5rem}
.sidebar a{display:block;padding:.32rem .6rem;border-radius:8px;color:var(--dim);font-size:.88rem}
.sidebar a:hover{background:var(--panel);color:#fff;text-decoration:none}
.sidebar a.active{background:var(--panel);color:var(--primary);font-weight:600}
.content{flex:1;min-width:0;max-width:820px}
.content h1{font-size:1.9rem;line-height:1.7;margin:.2rem 0 1rem}
.content h2{font-size:1.45rem;margin:2.2rem 0 .8rem;padding-top:.6rem;
border-top:1px solid var(--line)}
.content h3{font-size:1.15rem;margin:1.6rem 0 .6rem}
.content img{max-width:100%;border-radius:16px;border:1px solid var(--line);
margin:1rem 0;display:block;margin-inline:auto}
.content .figure-caption{text-align:center;color:var(--dim);font-size:.85rem;margin:-.4rem 0 1.4rem}
table{width:100%;border-collapse:collapse;margin:1.2rem 0;font-size:.92rem}
th,td{border:1px solid var(--line);padding:.55rem .8rem}
th{background:var(--panel)}
.table-wrap{overflow-x:auto}
pre{background:#0A1428;border:1px solid var(--line);border-radius:12px;
padding:1rem 1.2rem;overflow-x:auto;direction:ltr;text-align:left;font-size:.85rem;line-height:1.7}
code{font-family:"JetBrains Mono",Consolas,monospace;font-size:.88em;
background:#0A1428;border:1px solid var(--line);border-radius:6px;padding:.08em .35em}
pre code{border:0;background:transparent;padding:0}
blockquote{margin:1.2rem 0;padding:.8rem 1.2rem;background:var(--panel);
border-inline-start:4px solid var(--primary);border-radius:10px}
blockquote.callout{border-inline-start-width:5px}
blockquote.callout .callout-title{margin:0 0 .4rem;font-weight:700}
blockquote.tip{border-color:var(--green)}blockquote.note{border-color:var(--primary)}
blockquote.warning{border-color:var(--amber)}blockquote.important{border-color:var(--purple)}
blockquote.caution{border-color:var(--red)}
blockquote.tip .callout-title{color:var(--green)}
blockquote.note .callout-title{color:var(--primary)}
blockquote.warning .callout-title{color:var(--amber)}
blockquote.important .callout-title{color:var(--purple)}
blockquote.caution .callout-title{color:var(--red)}
blockquote p:first-child{margin-top:0}blockquote p:last-child{margin-bottom:0}
.mermaid{background:var(--panel);border:1px solid var(--line);border-radius:12px;
padding:1rem;margin:1.2rem 0}
ul.task{list-style:none;padding-inline-start:.4rem}
.footer{border-top:1px solid var(--line);color:var(--dim);text-align:center;
padding:1.6rem 1rem;font-size:.85rem}
.footer a{margin:0 .45rem}
.landing{text-align:center;padding:2.4rem 1.2rem}
.landing .hero-img{max-width:min(860px,92vw);margin:0 auto}
.landing h1{font-size:2.1rem;margin:1.2rem 0 .4rem}
.landing .tagline{color:var(--dim);font-size:1.12rem;margin:0 0 1.6rem}
.cta{display:inline-block;margin:.35rem;padding:.72rem 1.5rem;border-radius:999px;
font-weight:700;background:var(--primary);color:#04121F}
.cta.alt{background:transparent;border:1px solid var(--line);color:var(--ink)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));
gap:1rem;max-width:980px;margin:2rem auto;text-align:start}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:1.15rem}
.card h3{margin:.15rem 0 .5rem;font-size:1.05rem}
.card p{margin:0;color:var(--dim);font-size:.9rem;line-height:1.9}
@media(max-width:880px){.wrap{flex-direction:column}.sidebar{width:100%;position:static;
max-height:none;display:flex;flex-wrap:wrap;gap:.25rem}
.sidebar h3{width:100%}.sidebar a{font-size:.82rem}}
"""


def nav_for(root: str) -> str:
    return f"""<a href="{root}user-guide/fa/README.html">راهنمای فارسی</a>
<a href="{root}user-guide/en/README.html">English Guide</a>
<a href="{root}docs/README.html">مهندسی</a>
<a href="https://github.com/surena-prog/arena-vpn2">گیت‌هاب</a>
<a href="https://github.com/surena-prog/arena-vpn2/releases">⬇️ دانلود</a>"""


def page(title: str, body: str, lang: str = "fa", extra_head: str = "",
         root: str = "") -> str:
    dir_attr = ' dir="rtl"' if lang == "fa" else ' dir="ltr"'
    return f"""<!doctype html>
<html lang="{lang}"{dir_attr}>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<meta name="description" content="Arena VPN — فیلترشکن اندروید با چهار موتور Aether، Shroudly، Geph5 و VLESS. بدون روت، بدون Xray.">
<link rel="stylesheet" href="{root}style.css">
{extra_head}
</head>
<body>
<header class="topbar">
<span class="brand">🛡 Arena VPN</span>
{nav_for(root)}
</header>
{body}
<footer class="footer">
<a href="https://github.com/surena-prog/arena-vpn2">GitHub</a>·
<a href="https://github.com/surena-prog/arena-vpn2/releases">دانلود APK</a>·
<a href="https://github.com/surena-prog/arena-vpn2/blob/main/PRIVACY.md">حریم خصوصی</a>·
<a href="https://github.com/surena-prog/arena-vpn2/blob/main/LICENSE">AGPL-3.0</a>
<p>ساخته‌شده با <code>scripts/build-pages-site.py</code> — نسخهٔ اسناد همراه هر نسخهٔ APK.</p>
</footer>
</body>
</html>
"""


def _depth_root(repo_rel: str) -> str:
    """Path prefix from the generated page back to the site root."""
    depth = repo_rel.count("/")
    return "../" * depth


def sidebar_html(lang: str, chapters: "list[tuple[str, str]]", active_file: str, root: str) -> str:
    label = "راهنمای فارسی" if lang == "fa" else "English Guide"
    rows = []
    for fname, title in chapters:
        cls = ' class="active"' if fname == active_file else ""
        rows.append(f'<a{cls} href="{fname[:-3]}.html">{html.escape(title)}</a>')
    return (
        f'<aside class="sidebar"><h3>{label}</h3>'
        + f'<a href="{root}index.html">🏠 صفحه اصلی</a>'
        + "".join(rows)
        + "</aside>"
    )


def guide_page(md_path: str, lang: str, chapters: "list[tuple[str, str]]") -> str:
    src_dir = os.path.relpath(os.path.dirname(md_path), ROOT).replace(os.sep, "/")
    with open(md_path, encoding="utf-8") as fh:
        md_text = fh.read()
    content = blocks_to_html(md_text.splitlines(), src_dir)
    title = md_title(md_text, os.path.basename(md_path))
    fname = os.path.basename(md_path)
    root = "../../"
    side = sidebar_html(lang, chapters, fname, root)
    body = (
        f'<div class="wrap">{side}'
        f'<main class="content">{content}</main></div>'
    )
    mermaid = (
        '<script type="module">import mermaid from '
        '"https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";'
        'mermaid.initialize({startOnLoad:true,theme:"dark"});</script>'
        if 'class="mermaid"' in content
        else ""
    )
    return page(f"{title} · Arena VPN", body, lang=lang, extra_head=mermaid, root=root)


def doc_page(md_path: str) -> str:
    """Engineering docs (docs/, roadmap/): converted with root-relative chrome."""
    repo_rel = os.path.relpath(md_path, ROOT).replace(os.sep, "/")
    src_dir = os.path.dirname(repo_rel)
    root = _depth_root(repo_rel)
    with open(md_path, encoding="utf-8") as fh:
        md_text = fh.read()
    content = blocks_to_html(md_text.splitlines(), src_dir)
    title = md_title(md_text, os.path.basename(md_path))
    body = f'<div class="wrap"><main class="content">{content}</main></div>'
    mermaid = (
        '<script type="module">import mermaid from '
        '"https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.esm.min.mjs";'
        'mermaid.initialize({startOnLoad:true,theme:"dark"});</script>'
        if 'class="mermaid"' in content
        else ""
    )
    return page(f"{title} · Arena VPN", body, lang="fa", extra_head=mermaid, root=root)


def landing_page(version: str) -> str:
    jsonld = {
        "@context": "https://schema.org",
        "@graph": [
            {
                "@type": "WebSite",
                "@id": f"{SITE_URL}/#website",
                "url": f"{SITE_URL}/",
                "name": "Arena VPN",
                "alternateName": "آرنا وی‌پی‌ان",
                "inLanguage": ["fa", "en"],
                "potentialAction": {
                    "@type": "SearchAction",
                    "target": f"{SITE_URL}/user-guide/fa/README.html?q={{search_term_string}}",
                    "query-input": "required name=search_term_string",
                },
            },
            {
                "@type": "SoftwareApplication",
                "name": "Arena VPN",
                "operatingSystem": "Android",
                "applicationCategory": "CommunicationApplication",
                "softwareVersion": version,
                "url": f"{SITE_URL}/",
                "description": (
                    "فیلترشکن اندروید با چهار موتور Aether، Shroudly، Geph5 و VLESS — "
                    "بدون روت و بدون Xray."
                ),
                "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
            },
        ],
    }
    body = f"""
<main class="landing">
<img class="hero-img" src="user-guide/images/hero.svg" alt="Arena VPN — وقتی اینترنت می‌برد، Arena می‌ماند">
<h1>Arena VPN</h1>
<p class="tagline">وقتی اینترنت می‌برد، Arena می‌ماند — چهار موتور مستقل در یک برنامه</p>
<div>
<a class="cta" href="user-guide/fa/README.html">📖 راهنمای فارسی</a>
<a class="cta alt" href="user-guide/en/README.html">English Guide</a>
<a class="cta alt" href="https://github.com/surena-prog/arena-vpn2/releases">⬇️ دانلود APK</a>
</div>
<div class="cards">
<div class="card"><h3>🔵 Aether</h3><p>MASQUE H3/H2، WARP و Tor روی یک TUN — پایدار و سریع برای استفاده روزمره.</p></div>
<div class="card"><h3>🟠 Shroudly</h3><p>موتور C11 مبتنی بر zapret2 و ByeByeDPI — وقتی TLS فیلتر است ولی TCP باز است.</p></div>
<div class="card"><h3>🟢 Geph5</h3><p>رله‌های Rust با ۸ توپولوژی — نجات وقتی همه‌چیز بسته است.</p></div>
<div class="card"><h3>🟣 VLESS</h3><p>بدون Xray، ۶ توپولوژی و اسکنر IP تمیز Cloudflare — برای سرور شخصی.</p></div>
</div>
<div class="cards">
<div class="card"><h3>🧠 AutoPilot</h3><p>موتور و پریست را بر اساس شبکه فعلی خودکار انتخاب می‌کند.</p></div>
<div class="card"><h3>📶 حافظه هر شبکه</h3><p>وای‌فای خانه، سیم‌کارت جاده، مودم — هر شبکه تنظیمات خودش را دارد.</p></div>
<div class="card"><h3>🛡 حریم خصوصی</h3><p>بدون لاگ، قفل DNS، BlockCheck زنده — همه‌چیز روی دستگاه شما.</p></div>
<div class="card"><h3>📱 بدون روت</h3><p>نصب مستقیم APK، بدون Google Play، بدون سرویس‌های گوگل.</p></div>
</div>
</main>"""
    extra = (
        '<script type="application/ld+json">'
        + json.dumps(jsonld, ensure_ascii=False, separators=(",", ":"))
        + "</script>"
    )
    return page("Arena VPN — فیلترشکن قوی بدون قطعی | ۴ موتور اندروید",
                body, lang="fa", extra_head=extra, root="")


# ── build ───────────────────────────────────────────────────────────────────


def read_version() -> str:
    with open(os.path.join(ROOT, "app", "build.gradle.kts"), encoding="utf-8") as fh:
        m = re.search(r'val computedVersionName = if \(ciRunNumber != null\) "([0-9][0-9.]*)',
                      fh.read())
    return m.group(1) if m else "0.0.0"


def _iter_mirror_md() -> "list[str]":
    """Repo-relative paths of every .md that gets an .html twin."""
    out = [p for p in MIRROR_MD_ROOT if os.path.isfile(os.path.join(ROOT, p))]
    for d in MIRROR_MD_DIRS:
        base = os.path.join(ROOT, d)
        for dirpath, _dirs, files in os.walk(base):
            for fname in sorted(files):
                if fname.endswith(".md"):
                    out.append(os.path.relpath(os.path.join(dirpath, fname), ROOT).replace(os.sep, "/"))
    return sorted(out)


def build(out_dir: str) -> "list[str]":
    """Build the site; returns list of generated .html files (site-relative)."""
    generated: "list[str]" = []
    os.makedirs(out_dir, exist_ok=True)

    style_path = os.path.join(out_dir, "style.css")
    with open(style_path, "w", encoding="utf-8") as fh:
        fh.write(STYLE.strip() + "\n")

    # raw copies (whole trees keep images and .md sources next to their html)
    for tree in RAW_TREES:
        src = os.path.join(ROOT, tree)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(out_dir, tree), dirs_exist_ok=True)
    for name in RAW_ROOT_FILES:
        src = os.path.join(ROOT, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(out_dir, name))

    version = read_version()
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(landing_page(version))
    generated.append("index.html")

    # mirrored markdown → html at the same relative path
    for repo_rel in _iter_mirror_md():
        src = os.path.join(ROOT, repo_rel)
        with open(src, encoding="utf-8") as fh:
            md_text = fh.read()
        if repo_rel.startswith("user-guide/fa/") or repo_rel.startswith("user-guide/en/"):
            lang = repo_rel.split("/")[1]
            guide_dir = os.path.dirname(src)
            names = sorted(f for f in os.listdir(guide_dir) if f.endswith(".md"))
            chapters = []
            for fname in names:
                with open(os.path.join(guide_dir, fname), encoding="utf-8") as fh:
                    chapters.append((fname, md_title(fh.read(), fname)))
            html_out = guide_page(src, lang, chapters)
        else:
            html_out = doc_page(src)
        out_rel = repo_rel[:-3] + ".html"
        out_path = os.path.join(out_dir, out_rel)
        os.makedirs(os.path.dirname(out_path), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(html_out)
        generated.append(out_rel)

    # robots + sitemap
    with open(os.path.join(out_dir, "robots.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n")
    # only the human-facing pages belong in the sitemap
    sitemap_pages = [g for g in generated
                     if not g.endswith("CHANGELOG.html") and "/architecture/" not in g]
    urls = [""] + sorted(sitemap_pages)
    with open(os.path.join(out_dir, "sitemap.xml"), "w", encoding="utf-8") as fh:
        fh.write('<?xml version="1.0" encoding="UTF-8"?>\n')
        fh.write('<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n')
        for rel in urls:
            priority = "1.0" if rel == "index.html" else "0.8"
            if rel.endswith("README.html"):
                priority = "0.9"
            loc = f"{SITE_URL}/{rel}" if rel else f"{SITE_URL}/"
            fh.write(f"  <url><loc>{loc}</loc><priority>{priority}</priority></url>\n")
        fh.write("</urlset>\n")
    return generated


def check() -> int:
    problems: "list[str]" = []
    with tempfile.TemporaryDirectory() as tmp:
        generated = build(tmp)

        expected = {"index.html", "README.html", "PRIVACY.html"}
        missing = expected - set(generated)
        for rel in sorted(missing):
            problems.append(f"missing generated page: {rel}")
        for repo_rel in _iter_mirror_md():
            want = repo_rel[:-3] + ".html"
            if want not in generated:
                problems.append(f"missing generated page: {want}")

        # sitemap ↔ served pages
        with open(os.path.join(tmp, "sitemap.xml"), encoding="utf-8") as fh:
            sitemap = fh.read()
        listed = set(re.findall(r"<loc>([^<]+)</loc>", sitemap))
        served = {f"{SITE_URL}/{rel}" for rel in generated}
        served.add(f"{SITE_URL}/")
        for loc in sorted(listed):
            if loc not in served:
                problems.append(f"sitemap lists unserved URL: {loc}")
        for rel in sorted(g for g in generated
                          if not g.endswith("CHANGELOG.html") and "/architecture/" not in g):
            want = f"{SITE_URL}/{rel}"
            if want not in listed:
                problems.append(f"sitemap missing URL: {want}")

        # JSON-LD parses and carries the current version
        with open(os.path.join(tmp, "index.html"), encoding="utf-8") as fh:
            index_html = fh.read()
        m = re.search(r'<script type="application/ld\+json">(.*?)</script>', index_html, re.S)
        if not m:
            problems.append("index.html: no JSON-LD block")
        else:
            try:
                data = json.loads(m.group(1))
                ver = data["@graph"][1].get("softwareVersion")
                if ver != read_version():
                    problems.append(
                        f"index.html: JSON-LD softwareVersion={ver} != gradle {read_version()}")
            except Exception as exc:  # noqa: BLE001
                problems.append(f"index.html: JSON-LD invalid: {exc}")

        # internal links + image refs resolve
        href_re = re.compile(r'(?:href|src)="([^"#?]+)[^"]*"')
        for dirpath, _dirs, files in os.walk(tmp):
            for fname in files:
                if not fname.endswith(".html"):
                    continue
                path = os.path.join(dirpath, fname)
                with open(path, encoding="utf-8") as fh:
                    content = fh.read()
                for target in href_re.findall(content):
                    if target.startswith(("http://", "https://", "mailto:", "data:")):
                        continue
                    resolved = os.path.normpath(os.path.join(dirpath, target))
                    if not os.path.exists(resolved):
                        rel = os.path.relpath(path, tmp)
                        problems.append(f"{rel}: broken internal ref {target}")

    if problems:
        for line in problems:
            print(f"FAIL {line}")
        print(f"site check: {len(problems)} problem(s)")
        return 1
    print(f"site check: {len(generated)} page(s), sitemap complete, JSON-LD valid, 0 broken refs")
    return 0


def main(argv: "list[str]") -> int:
    if "--check" in argv:
        return check()
    out = "_site"
    for i, arg in enumerate(argv):
        if arg == "--out" and i + 1 < len(argv):
            out = argv[i + 1]
    out_dir = os.path.join(ROOT, out) if not os.path.isabs(out) else out
    generated = build(out_dir)
    print(f"site build: {len(generated)} page(s) → {os.path.relpath(out_dir, ROOT)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
