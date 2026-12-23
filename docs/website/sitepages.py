"""Pages the builder writes itself: the page map, the root page of a
version, and the chapter pages that both the books and the archive show."""
from __future__ import annotations

import json
from pathlib import Path

from outline import Outline

LANG_NAMES = {"ja": "日本語", "en": "English"}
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
