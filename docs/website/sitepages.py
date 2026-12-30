"""Pages the builder writes itself: the page map, the root page of a
version, the chapter pages, llms.txt, sitemap.xml and the site's 404 page."""
from __future__ import annotations

import html
import json
from pathlib import Path
from xml.sax.saxutils import escape as xml_escape

from outline import Outline, PageEntry

REPO_URL = "https://github.com/takehaya/Vinbero"
DEFAULT_ORIGIN = "https://profile.takemio.net"
LANG_NAMES = {"ja": "日本語", "en": "English"}
LLMS_SECTIONS = (
    ("en", "English Documentation"),
    ("ja", "日本語ドキュメント"),
)
# Apply mdBook's palette before the first paint of the 404 page, while it
# fetches the book's 404 page.
EARLY_STYLES = ("css/variables.css", "css/general.css", "fonts/fonts.css")
THEME_INIT = """<script>
window.default_theme = matchMedia('(prefers-color-scheme: dark)').matches ? 'navy' : 'light';
(() => {
    let saved;
    try { saved = localStorage.getItem('mdbook-theme'); } catch {}
    const themes = ['light', 'rust', 'coal', 'navy', 'ayu'];
    document.documentElement.classList.add('js', themes.includes(saved) ? saved : window.default_theme);
})();
</script>"""
CHAPTER_STRINGS = {
    "ja": ("この章の構成", "ページ", "概要"),
    "en": ("In this chapter", "Page", "Summary"),
}


def page_map(outlines: dict[str, Outline]) -> list[dict[str, str]]:
    """Corresponding pages, as paths inside each language's book, paired by
    position in the outlines: every page, every chapter page and the print
    page. "stub" lists the languages whose page is a generated stub."""
    columns = [o.pages() for o in outlines.values()]
    rows: list[dict] = []
    for pages in zip(*columns):
        row = {lang: page.staged_path[:-3] + ".html" for lang, page in zip(outlines, pages)}
        stubs = [lang for lang, page in zip(outlines, pages) if not page.exists]
        if stubs:
            row["stub"] = stubs
        rows.append(row)
    for chapters in zip(*(o.chapters() for o in outlines.values())):
        rows.append({lang: ch.staged_path[:-3] + ".html" for lang, ch in zip(outlines, chapters)})
    rows.append({lang: "print.html" for lang in outlines})
    return rows


def switch_targets(rows: list[dict], lang: str) -> dict[str, str]:
    """For the language switch of one book: its page paths mapped to the
    paths of the same pages in the other language's book."""
    others = [other for other in rows[0] if other not in (lang, "stub")]
    if not others:
        return {}
    return {row[lang]: row[others[0]] for row in rows}


def write_version_files(version_dir: Path, version: str, languages: list[str], rows: list[dict]) -> None:
    """Write pages.json and the root page of one version."""
    pages = [
        {key: value if key == "stub" else f"{key}/{value}" for key, value in row.items()}
        for row in rows
    ]
    (version_dir / "pages.json").write_text(
        json.dumps({"version": version, "languages": languages, "pages": pages},
                   ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8",
    )
    (version_dir / "index.html").write_text(root_page(languages), encoding="utf-8")


def root_page(languages: list[str]) -> str:
    """Open English at a language-neutral URL, even after a switch to Japanese."""
    languages = sorted(languages, key=lambda lang: lang != "en")
    target = f"{languages[0]}/"
    links = " / ".join(
        f'<a href="{lang}/" hreflang="{lang}" lang="{lang}">{LANG_NAMES[lang]}</a>'
        for lang in languages
    )
    alternates = "".join(
        f'<link rel="alternate" hreflang="{lang}" href="{lang}/">\n' for lang in languages
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Vinbero documentation</title>
{alternates}<script>location.replace({json.dumps(target)} + location.search + location.hash);</script>
<noscript><meta http-equiv="refresh" content="0; url={target}"></noscript>
</head>
<body>
<p>Vinbero documentation: {links}</p>
</body>
</html>
"""


def chapter_markdown(lang: str, title: str, pages: list[tuple[str, str, str]]) -> str:
    """The Markdown of a chapter's landing page: its title and a table of
    its pages, each given as (title, link, summary)."""
    contents, page, summary = CHAPTER_STRINGS[lang]
    lines = [f"# {title}", "", f"## {contents}", "", f"| {page} | {summary} |", "|---|---|"]
    lines += [f"| [{name}]({link}) | {text} |" for name, link, text in pages]
    return "\n".join(lines) + "\n"


def absolute_site_url(site_url: str) -> str:
    """Return an absolute site root URL ending with a single slash."""
    if site_url.startswith(("http://", "https://")):
        return site_url.rstrip("/") + "/"
    path = site_url.strip("/")
    return f"{DEFAULT_ORIGIN}/{path}/" if path else f"{DEFAULT_ORIGIN}/"


def _llms_page_line(base: str, lang: str, page: PageEntry) -> str:
    url = f"{base}{lang}/{page.staged_path[:-3]}.html"
    if page.summary:
        return f"- [{page.title}]({url}): {page.summary}"
    return f"- [{page.title}]({url})"


def llms_txt(site_url: str, outlines: dict[str, Outline]) -> str:
    """Generate llms.txt listing all documentation pages with absolute URLs."""
    base = absolute_site_url(site_url)
    lines = [
        "# Vinbero Documentation",
        "",
        "> Vinbero is an eBPF/XDP-based SRv6 software router with an in-process "
        "GoBGP control plane supporting L3VPN, EVPN L2VPN, uSID/C-SID, SR Policy, "
        "MUP, GTP-U, Kubernetes CNI, and XDP/WASM plugins.",
    ]
    for lang, heading in LLMS_SECTIONS:
        outline = outlines.get(lang)
        if outline is None:
            continue
        lines.extend(["", f"## {heading}"])
        if outline.intro.exists:
            lines.extend(["", _llms_page_line(base, lang, outline.intro)])
        for part in outline.parts:
            lines.extend(["", f"### {part.title}"])
            part_pages = [p for p in part.pages if p.exists]
            if part_pages:
                lines.append("")
                lines.extend(_llms_page_line(base, lang, p) for p in part_pages)
            for ch in part.chapters:
                ch_pages = [p for p in ch.pages if p.exists]
                if not ch_pages:
                    continue
                lines.extend(["", f"#### {ch.title}", ""])
                lines.extend(_llms_page_line(base, lang, p) for p in ch_pages)
    return "\n".join(lines) + "\n"


def sitemap_xml(site_url: str, outlines: dict[str, Outline]) -> str:
    """Generate sitemap.xml listing the site root, language roots, and existing pages."""
    base = absolute_site_url(site_url)
    urls = [base]
    for lang, outline in outlines.items():
        urls.append(f"{base}{lang}/")
        for page in outline.pages():
            if page.exists:
                urls.append(f"{base}{lang}/{page.staged_path[:-3]}.html")
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
        *(f"  <url><loc>{xml_escape(url)}</loc></url>" for url in urls),
        "</urlset>",
    ]
    return "\n".join(lines) + "\n"


def not_found_page(site_url: str, sources: dict[str, dict[str, str]], releases: list[str],
                   script: str) -> str:
    """The site's 404.html, which GitHub Pages serves for every path without
    a file. script (not-found.js) gets the site root, the source file of
    each page of main's books (sources, by language) and the release tags
    that are not built as books. Served at any depth, so every URL is
    absolute."""
    if "</script" in script.lower():
        raise ValueError("not-found.js must not contain </script")
    root = html.escape(site_url, quote=True)
    data = json.dumps({"root": site_url, "sources": sources, "releases": releases},
                      ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    styles = "".join(f'<link rel="stylesheet" href="{root}ja/{name}">' for name in EARLY_STYLES)
    return f"""<!doctype html>
<html class="sidebar-hidden"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><meta name="color-scheme" content="light dark">
{THEME_INIT}
{styles}
<style>#fallback{{max-width:820px;margin:4em auto;padding:0 20px}}
#fallback a{{color:inherit;text-decoration:underline}}</style>
<link rel="icon" href="{root}ja/favicon.png">
<title>Vinbero</title>
<script>const siteData = {data};
{script}</script></head>
<body><noscript><div id="fallback">
<p lang="ja">このページは見つかりません。以前の固定URLは、JavaScript が有効なら GitHub の同じページに移動します。</p>
<p lang="en">Page not found. With JavaScript, an earlier permalink moves to the same page on GitHub.</p>
<p><a href="{root}ja/" lang="ja">日本語</a> / <a href="{root}en/" lang="en">English</a> /
<a href="{REPO_URL}">GitHub</a></p></div></noscript></body></html>
"""
