#!/usr/bin/env python3
"""Build the Vinbero documentation site with mdBook.

Each version has a Japanese book built from docs/OUTLINE.md in ja/ and, when
the tree has docs/OUTLINE.en.md, an English book in en/. Entries of the two
outlines correspond by position; an entry whose file does not exist yet gets
a stub page that links to the other language. The version root holds a page
that picks a language, and pages.json, the map of corresponding pages.

The build prints the language parity report of the outlines (parity.py).
With --strict, any difference it lists stops the build. Broken links,
broken anchors and builder errors always stop it.

Mermaid code blocks become <pre class="mermaid"> elements that
mermaid-init.js renders in the browser with the vendored Mermaid build in
vendor/, whose checksum is in vendor/SHA256SUMS.

By default only the current tree is built into build/site/. With
--all-versions, the newest MAX_VERSIONS release tags that contain
docs/OUTLINE.md are also built, each from its own tree, into
build/site/vX.Y.Z/. Every version uses the build script, CSS and JavaScript
of this checkout. The site has no other copies: any other commit is a link
to the page's source file at that commit on GitHub. The site's 404.html
(not-found.js) sends the commit permalinks of earlier deployments, and
releases that are no longer built, to GitHub.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote

import parity
import sitepages
from outline import LANGS, Outline, PageEntry, check_files, has_outline, parse_outline

ROOT = Path(__file__).resolve().parents[2]
REPO_URL = "https://github.com/takehaya/Vinbero"
WEBSITE_DIR = ROOT / "docs" / "website"
# The site's storage grows only with release books: the newest eight are built.
MAX_VERSIONS = 8
TAG_RE = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
THEME_FILES = ("custom.css", "home.css", "labs.css", "sidebar-fold.js", "reader.js", "lab-models.js", "labs.js", "figures.js")
VERSIONED_ASSETS = (*THEME_FILES, "toc.js", "searcher.js", "version-switcher.js", "mermaid-init.js", "favicon.png")
# The site branding comes from design/ of the current tree for all releases.
BRAND = {"brand-b.png": "logo.png", "brand-w.png": "logo-w.png"}
FAVICON = "prime.png"
MERMAID = "mermaid-11.17.2.min.js"
MAIN_LABEL = "main（開発版）"
STRINGS = {
    "ja": {
        "figure": "図",
        "enlarge": "拡大",
        "versioned_title": "{title}（{ref}）",
        "stub": "このページの日本語版はまだありません。[英語のページ]({other})をご覧ください。",
        "see": "日本語では [{title}]({see}) で同じ内容を説明しています。",
    },
    "en": {
        "figure": "Figure",
        "enlarge": "Enlarge",
        "versioned_title": "{title} ({ref})",
        "stub": "This page is not available in English yet. Read the [Japanese page]({other}).",
        "see": "Until then, [{title}]({see}) covers the same subject in English.",
    },
}

FIG_DEF_RE = re.compile(
    r'^!\[([^\]]*)\]\(([^)]*figures/svg/([^/)]+\.svg))\)\{([^}]*)\}\s*$'
)
FIG_REF_RE = re.compile(r'^(図)?\[-@fig:([\w-]+)\]$')
# A raw <img> or <source> tag; a quoted attribute may contain ">".
IMAGE_TAG = r'<(?:img|source)\b(?:[^>"\']|"[^"]*"|\'[^\']*\')*>'
# A link label may hold an image, as in [![Logo](logo.png)](https://...).
LABEL = r'(?:!\[[^\]]*\]\([^)\s]+(?:\s+"[^"]*")?\)|[^\]`]|`+[^`]*?`+)*'
MD_LINK_RE = re.compile(rf'^(!?)\[({LABEL})\]\(([^)\s]+(?:\s+"[^"]*")?)\)$')
MD_IMAGE_RE = re.compile(r'!\[([^\]]*)\]\(([^)\s]+)(\s+"[^"]*")?\)')
INLINE_TOKEN_RE = re.compile(
    r'(`+[^`]*?`+)'
    rf'|(!?\[{LABEL}\]\([^)\s]+(?:\s+"[^"]*")?\))'
    r'|((?:図)?\[-@fig:[\w-]+\])'
    # A raw HTML <img> or <source> on one line, outside code spans.
    rf'|({IMAGE_TAG})'
)
# The image attributes of a raw HTML tag, quoted either way.
IMAGE_ATTR_RE = re.compile(r'(\s(?:src|srcset)=)(["\'])(.*?)\2', re.S)
IMAGE_TAG_RE = re.compile(IMAGE_TAG)


def srcset_candidates(value: str) -> list[list[str]]:
    """The candidates of a srcset, each as its URL and descriptors. A comma
    ends a candidate after a descriptor or before a space, so that a URL
    may itself contain commas."""
    return [parts for candidate in re.split(r'(?<=\d[wx]),\s*|,\s+', value.strip())
            if (parts := candidate.split())]
FENCE_RE = re.compile(r'^\s*(`{3,}|~{3,})')
MERMAID_FENCE_RE = re.compile(r'^(\s*)(`{3,}|~{3,})\s*mermaid\s*$')


@dataclass(frozen=True)
class Source:
    """The tree a book is built from and the git ref its repository links use."""
    root: Path
    ref: str
    commit: str = ""


@dataclass(frozen=True)
class Links:
    """Where the pages of both languages are staged, for rewriting links.

    A link to a page of this book's outline stays in the book. A link to a
    page of the other language's outline goes to that page in the other
    language's book, which is the sibling directory other_lang/.
    """
    lang: str
    own: dict[str, str]
    other_lang: str = ""
    other: dict[str, str] = field(default_factory=dict)

    def resolve(self, rel_repo: str, current_staged: str) -> str | None:
        if rel_repo in self.own:
            return posix_relpath(self.own[rel_repo], current_staged)
        if rel_repo in self.other:
            return cross_book_relpath(
                self.other_lang, html_path(self.other[rel_repo]), self.lang, current_staged
            )
        return None


def html_path(staged_path: str) -> str:
    return staged_path[:-len(".md")] + ".html"


def scan_figures_in_markdown(md_text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    fence: str | None = None
    for line in md_text.splitlines():
        m_fence = FENCE_RE.match(line)
        if m_fence:
            marker = m_fence.group(1)
            if fence is None:
                fence = marker
            elif marker[0] == fence[0] and len(marker) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        m_fig = FIG_DEF_RE.match(line)
        if m_fig:
            svg_name = m_fig.group(3)
            attrs = m_fig.group(4)
            m_id = re.search(r'#fig:([\w-]+)', attrs)
            if not m_id:
                raise ValueError(f"Figure missing #fig: id: {line}")
            found.append((m_id.group(1), svg_name))
    return found


def format_caption_html(caption: str) -> str:
    escaped = html.escape(caption, quote=False)
    return re.sub(r'`([^`]+)`', r'<code>\1</code>', escaped)


def render_figure_html(
    caption: str, rel_src: str, fig_num: str, fig_id: str, lang: str
) -> str:
    alt_escaped = html.escape(caption, quote=True)
    cap_html = format_caption_html(caption)
    return (
        f'<figure id="fig-{fig_id}" class="book-figure">\n'
        f'  <a class="figure-link" href="{rel_src}">'
        f'<img src="{rel_src}" alt="{alt_escaped}" loading="lazy"></a>\n'
        f'  <figcaption><span class="fig-num">{STRINGS[lang]["figure"]} {fig_num}</span>'
        f'<span>{cap_html}</span>'
        f'<a href="{rel_src}" class="figure-zoom"><i class="fa fa-search-plus" aria-hidden="true"></i> '
        f'{STRINGS[lang]["enlarge"]}</a></figcaption>\n'
        f'</figure>'
    )


def posix_relpath(target_staged: str, current_staged: str) -> str:
    cur_dir = posixpath.dirname(current_staged) or "."
    return posixpath.relpath(target_staged, cur_dir)


def cross_book_relpath(target_lang: str, target: str, current_lang: str, current: str) -> str:
    """Relative path from a page of one book to a page of the sibling book."""
    cur_dir = posixpath.dirname(f"v/{current_lang}/{current}")
    return posixpath.relpath(f"v/{target_lang}/{target}", cur_dir)


def rewrite_link_target(
    raw_target: str,
    orig_repo_path: str,
    current_staged: str,
    links: Links,
    src: Source,
) -> str:
    target = raw_target.strip()
    title_suffix = ""
    m_title = re.match(r'^(\S+)(\s+"[^"]*")$', target)
    if m_title:
        target = m_title.group(1)
        title_suffix = m_title.group(2)

    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1]

    if (
        not target
        or target.startswith("#")
        or target.startswith("http://")
        or target.startswith("https://")
        or target.startswith("mailto:")
    ):
        return raw_target

    if "#" in target:
        path_part, frag = target.split("#", 1)
        frag_suffix = f"#{frag}"
    else:
        path_part = target
        frag_suffix = ""

    if not path_part:
        return raw_target

    src_dir = (src.root / orig_repo_path).parent
    resolved = (src_dir / unquote(path_part)).resolve()
    try:
        rel_repo = resolved.relative_to(src.root).as_posix()
    except ValueError as exc:
        raise ValueError(
            f"{orig_repo_path}: link escapes repository root: {raw_target}"
        ) from exc

    rel_staged = links.resolve(rel_repo, current_staged)
    if rel_staged is not None:
        return f"{rel_staged}{frag_suffix}{title_suffix}"

    if resolved.is_dir():
        readme_rel = f"{rel_repo}/README.md" if rel_repo != "." else "README.md"
        if rel_repo.startswith("docs/") and readme_rel in links.own:
            rel_staged = posix_relpath(links.own[readme_rel], current_staged)
            return f"{rel_staged}{frag_suffix}{title_suffix}"
        if rel_repo == ".":
            return f"{REPO_URL}{title_suffix}"
        return f"{REPO_URL}/tree/{src.ref}/{rel_repo}{frag_suffix}{title_suffix}"

    if resolved.is_file():
        return f"{REPO_URL}/blob/{src.ref}/{rel_repo}{frag_suffix}{title_suffix}"

    raise FileNotFoundError(
        f"{orig_repo_path}: broken relative link target {raw_target!r} (resolved to {rel_repo})"
    )


def stage_image(
    raw_target: str, orig_repo_path: str, current_staged: str, src: Source,
    assets: set[str] | None,
) -> str:
    """The path in the book of an image the page shows. mdBook copies only
    what is in the book's source folder, so the image is added to assets,
    the files build_book copies there, at its path in the repository."""
    target = raw_target.strip()
    if not target or re.match(r'^(?:[a-z][a-z0-9+.-]*:|//|#)', target, re.I):
        return raw_target
    target, suffix = re.match(r'^([^?#]*)(.*)$', target).groups()
    resolved = ((src.root / orig_repo_path).parent / unquote(target)).resolve()
    try:
        rel_repo = resolved.relative_to(src.root).as_posix()
    except ValueError as exc:
        raise ValueError(f"{orig_repo_path}: image escapes repository root: {raw_target}") from exc
    if not resolved.is_file():
        raise FileNotFoundError(f"{orig_repo_path}: missing image {raw_target!r} (resolved to {rel_repo})")
    if assets is not None:
        assets.add(rel_repo)
    return quote(posix_relpath(rel_repo, current_staged)) + suffix


def stage_tag_images(tag: str, stage) -> str:
    """A raw <img> or <source> tag with each src and srcset image staged."""
    def repl(match: re.Match[str]) -> str:
        name, quote_mark, value = match.groups()
        if name.strip().startswith("srcset"):
            value = ", ".join(" ".join([stage(parts[0]), *parts[1:]])
                              for parts in srcset_candidates(value))
        else:
            value = stage(value)
        return f"{name}{quote_mark}{value}{quote_mark}"
    return IMAGE_ATTR_RE.sub(repl, tag)


def transform_inline_line(
    line: str,
    orig_repo_path: str,
    current_staged: str,
    fig_index: dict[str, tuple[str, str]],
    links: Links,
    src: Source,
    assets: set[str] | None = None,
) -> str:
    def stage(target: str) -> str:
        return stage_image(target, orig_repo_path, current_staged, src, assets)

    def md_image(match: re.Match[str]) -> str:
        return f"![{match.group(1)}]({stage(match.group(2))}{match.group(3) or ''})"

    def repl_token(match: re.Match[str]) -> str:
        code_span, md_link, fig_ref = match.group(1), match.group(2), match.group(3)
        if code_span is not None:
            return code_span
        if match.group(4) is not None:
            return stage_tag_images(match.group(4), stage)
        if fig_ref is not None:
            m_fig = FIG_REF_RE.match(fig_ref)
            assert m_fig is not None
            prefix = m_fig.group(1) or ""
            fig_id = m_fig.group(2)
            if fig_id not in fig_index:
                raise ValueError(f"{orig_repo_path}: unknown figure reference @fig:{fig_id}")
            fig_num, target_staged = fig_index[fig_id]
            label = f"{prefix}{fig_num}" if prefix else fig_num
            if target_staged == current_staged:
                return f"[{label}](#fig-{fig_id})"
            rel_target = posix_relpath(target_staged, current_staged)
            return f"[{label}]({rel_target}#fig-{fig_id})"
        assert md_link is not None
        m_link = MD_LINK_RE.match(md_link)
        assert m_link is not None
        bang, label, target = m_link.group(1), m_link.group(2), m_link.group(3)
        if bang == "!":
            return MD_IMAGE_RE.sub(md_image, md_link)
        label = MD_IMAGE_RE.sub(md_image, label)
        label = IMAGE_TAG_RE.sub(lambda tag: stage_tag_images(tag.group(0), stage), label)
        new_target = rewrite_link_target(
            target, orig_repo_path, current_staged, links, src
        )
        return f"[{label}]({new_target})"

    return INLINE_TOKEN_RE.sub(repl_token, line)


# The line that links a page to its other-language file on GitHub, such as
# "*(日本語: [README.ja.md](./README.ja.md))*". The site has a language
# switch instead, so the line is dropped when it stands next to the title.
LANG_TOGGLE_LINE_RE = re.compile(
    r"^\*\((?:English|日本語)\s*[:：]\s*\[[^\]]*\]\((?:\./)?[^)\s]+\.md\)\)\*$"
)


def strip_language_toggle(md_text: str) -> str:
    """Drop the language link that stands above the title, or as the first
    paragraph below it, together with the blank line after it."""
    lines = md_text.splitlines()
    i = 0
    while i < len(lines) and not lines[i].strip():
        i += 1
    if i < len(lines) and lines[i].lstrip().startswith("# "):
        i += 1
        while i < len(lines) and not lines[i].strip():
            i += 1
    if i < len(lines) and LANG_TOGGLE_LINE_RE.match(lines[i].strip()):
        end = i + 1
        while end < len(lines) and not lines[end].strip():
            end += 1
        del lines[i:end]
    return "\n".join(lines) + ("\n" if md_text.endswith("\n") else "")


def mermaid_html(indent: str, body: list[str]) -> list[str]:
    """A Mermaid block as a <pre class="mermaid"> element: mermaid-init.js
    draws it, and without JavaScript the reader sees its source. The
    element keeps the indentation of the fence, so that a block in a list
    item stays in it."""
    escaped = [html.escape(line, quote=False) for line in body]
    return ["", f'{indent}<pre class="mermaid">', *escaped, f"{indent}</pre>", ""]


def markdown_blocks(md_text: str):
    """Split Markdown into ("text", line) for a line outside fenced code,
    ("code", line) for a line of a fenced block (its fences included), and
    ("mermaid", lines) for the HTML lines that replace a Mermaid block. A
    Mermaid fence that is never closed stays code, like any open fence."""
    fence: str | None = None
    mermaid: tuple[str, str, list[str]] | None = None
    for line in md_text.splitlines():
        m_fence = FENCE_RE.match(line)
        if fence is None:
            if not m_fence:
                yield "text", line
                continue
            fence = m_fence.group(1)
            m_mermaid = MERMAID_FENCE_RE.match(line)
            if m_mermaid:
                mermaid = (m_mermaid.group(1), line, [])
            else:
                yield "code", line
            continue
        marker = m_fence.group(1) if m_fence else ""
        if marker and marker[0] == fence[0] and len(marker) >= len(fence) \
                and not line.strip()[len(marker):]:
            fence = None
            if mermaid is not None:
                yield "mermaid", mermaid_html(mermaid[0], mermaid[2])
                mermaid = None
            else:
                yield "code", line
            continue
        if mermaid is not None:
            mermaid[2].append(line)
        else:
            yield "code", line
    if mermaid is not None:
        for line in (mermaid[1], *mermaid[2]):
            yield "code", line


def transform_markdown(
    md_text: str,
    orig_repo_path: str,
    current_staged: str,
    fig_index: dict[str, tuple[str, str]],
    links: Links,
    src: Source,
    assets: set[str] | None = None,
) -> str:
    """The page as staged in the book: the language link dropped, Mermaid
    blocks as HTML, figures numbered, and links and images rewritten.
    assets collects the repository files the page's images need."""
    out_lines: list[str] = []

    for kind, item in markdown_blocks(strip_language_toggle(md_text)):
        if kind == "mermaid":
            out_lines.extend(item)
            continue
        if kind == "code":
            out_lines.append(item)
            continue
        line = item
        m_fig = FIG_DEF_RE.match(line)
        if m_fig:
            caption = m_fig.group(1)
            svg_name = m_fig.group(3)
            attrs = m_fig.group(4)
            m_id = re.search(r'#fig:([\w-]+)', attrs)
            if not m_id:
                raise ValueError(f"{orig_repo_path}: figure missing #fig: id: {line}")
            fig_id = m_id.group(1)
            fig_num, _ = fig_index[fig_id]
            rel_src = posix_relpath(f"figures/svg/{svg_name}", current_staged)
            out_lines.append(
                render_figure_html(caption, rel_src, fig_num, fig_id, links.lang)
            )
            continue

        out_lines.append(
            transform_inline_line(
                line,
                orig_repo_path,
                current_staged,
                fig_index,
                links,
                src,
                assets,
            )
        )

    return "\n".join(out_lines) + "\n"


def adapt_searcher(path: Path) -> None:
    """Fix input and keyboard handling in the pinned mdBook 0.4.43 search UI."""
    script = path.read_text(encoding="utf-8")
    patches = (
        # Input covers paste and the native clear button. Do not interrupt IME conversion.
        ("searchbar.addEventListener('keyup', function(e) { searchbarKeyUpHandler(); }, false);",
         """searchbar.addEventListener('input', function(e) {
            if (!e.isComposing) searchbarKeyUpHandler();
        });
        searchbar.addEventListener('compositionend', searchbarKeyUpHandler);"""),
        ("function globalKeyHandler(e) {",
         """function globalKeyHandler(e) {
        if (e.isComposing || e.keyCode === 229) return;"""),
        ("hasFocus() && e.keyCode === DOWN_KEYCODE",
         "hasFocus() && searchresults.firstElementChild && e.keyCode === DOWN_KEYCODE"),
        # Clearing removes the rows. Repeating the previous query must rebuild them.
        ("showResults(false);", 'current_searchterm = "";\n            showResults(false);'),
        ("function formatSearchMetric(count, searchterm) {",
         """function formatSearchMetric(count, searchterm) {
        if (document.documentElement.lang === 'ja') {
            return '「' + searchterm + '」の検索結果　' + count + ' 件を表示';
        }"""),
    )
    for old, new in patches:
        if script.count(old) != 1:
            raise ValueError(f"Unexpected searcher.js in {path}, check the mdBook version: {old}")
        script = script.replace(old, new)
    path.write_text(script, encoding="utf-8")


def version_asset_urls(book_dir: Path, referenced_svgs: set[str]) -> None:
    """Keep a newly deployed book from loading an older cached theme or diagram.

    Run after link verification so the original paths are still checked. Keep
    mdBook's highlight stylesheet URLs intact because book.js selects by suffix.
    """
    assets = [*VERSIONED_ASSETS, *(f"figures/svg/{name}" for name in referenced_svgs)]
    versions = {
        path: hashlib.sha256((book_dir / path).read_bytes()).hexdigest()[:12]
        for path in assets
    }
    attr = re.compile(r'\b(?:href|src)="([^"?#:]+)"')
    for page in book_dir.rglob("*.html"):
        parent = page.parent.relative_to(book_dir).as_posix()

        def version(match: re.Match[str]) -> str:
            # print.html can contain paths like cli/../figures/svg/example.svg.
            path = posixpath.normpath(posixpath.join(parent, match.group(1)))
            if path not in versions:
                return match.group(0)
            return f'{match.group(0)[:-1]}?v={versions[path]}"'

        content = page.read_text(encoding="utf-8")
        page.write_text(attr.sub(version, content), encoding="utf-8")


def normalize_and_verify_built_site(
    site_dir: Path,
    books: dict[str, tuple[dict[str, tuple[str, str]], set[str]]],
) -> None:
    """Check the books of one version together, so that links between the
    languages are checked too. site_dir is the version root; books maps each
    language (its directory) to the figure index and SVGs of its book."""
    html_files = sorted(f for lang in books for f in (site_dir / lang).rglob("*.html"))
    assert html_files, f"No HTML files generated in {site_dir}"

    def in_book(rel_html: str) -> str:
        return rel_html.split("/", 1)[1]

    for lang in books:
        index_html = (site_dir / lang / "index.html").read_text(encoding="utf-8")
        assert 'name="robots"' not in index_html or "noindex" not in index_html, (
            f"Unexpected noindex meta tag in {lang}/index.html"
        )
    ids_by_page: dict[str, set[str]] = {}
    collapsed_id_map: dict[str, dict[str, str]] = {}
    fig_anchors: dict[str, set[str]] = {lang: set() for lang in books}
    errors: list[str] = []

    for html_path in html_files:
        rel_html = html_path.relative_to(site_dir).as_posix()
        if in_book(rel_html) == "print.html":
            continue
        content = html_path.read_text(encoding="utf-8")
        stripped_code = re.sub(r'<(pre|code)\b[^>]*>.*?</\1>', "", content, flags=re.S)
        for token in ("[-@fig:", "{#fig:"):
            if token in stripped_code:
                errors.append(f"{rel_html}: leftover figure syntax {token!r}")

        page_ids = set(re.findall(r'\bid="([^"]+)"', content))
        ids_by_page[rel_html] = page_ids
        cmap: dict[str, str] = {}
        for pid in page_ids:
            collapsed = re.sub(r'-+', '-', pid)
            cmap.setdefault(collapsed, pid)
        collapsed_id_map[rel_html] = cmap
        for pid in page_ids:
            if pid.startswith("fig-"):
                fig_anchors[rel_html.split("/", 1)[0]].add(pid)

    for lang, (fig_index, referenced_svgs) in books.items():
        expected_fig_anchors = {f"fig-{fid}" for fid in fig_index}
        missing_figs = sorted(expected_fig_anchors - fig_anchors[lang])
        if missing_figs:
            errors.append(f"{lang}: missing figure anchors in HTML: {missing_figs[:10]}")
        for svg_name in sorted(referenced_svgs):
            if not (site_dir / lang / "figures" / "svg" / svg_name).is_file():
                errors.append(f"{lang}: missing copied SVG figures/svg/{svg_name}")

    href_re = re.compile(r'href="([^"]+)"')
    img_re = IMAGE_TAG_RE
    for html_path in html_files:
        rel_html = html_path.relative_to(site_dir).as_posix()
        if in_book(rel_html) in ("print.html", "404.html"):
            continue
        content = html_path.read_text(encoding="utf-8")
        changed = False

        def check_and_fix_href(match: re.Match[str]) -> str:
            nonlocal changed
            href = match.group(1)
            if (
                href.startswith("http://")
                or href.startswith("https://")
                or href.startswith("mailto:")
                or href.startswith("javascript:")
                or href.startswith("data:")
            ):
                return match.group(0)

            if "#" in href:
                page_part, raw_frag = href.split("#", 1)
            else:
                page_part, raw_frag = href, ""

            if not page_part:
                target_rel = rel_html
            else:
                if page_part.startswith("/"):
                    return match.group(0)
                cur_dir = posixpath.dirname(rel_html)
                joined = posixpath.normpath(
                    posixpath.join(cur_dir, unquote(page_part)) if cur_dir else unquote(page_part)
                )
                if not (site_dir / joined).is_file():
                    errors.append(f"{rel_html}: broken internal href {href!r}")
                    return match.group(0)
                if not joined.endswith(".html"):
                    return match.group(0)
                target_rel = joined

            if not raw_frag:
                return match.group(0)

            frag = unquote(raw_frag)
            target_ids = ids_by_page.get(target_rel, set())
            if frag in target_ids:
                return match.group(0)

            collapsed = re.sub(r'-+', '-', frag)
            mapped = collapsed_id_map.get(target_rel, {}).get(collapsed)
            if mapped:
                changed = True
                encoded = quote(mapped, safe="-_.:")
                new_href = f"{page_part}#{encoded}" if page_part else f"#{encoded}"
                return f'href="{new_href}"'

            errors.append(
                f"{rel_html}: broken anchor {href!r} (target={target_rel}, fragment={frag!r})"
            )
            return match.group(0)

        new_content = href_re.sub(check_and_fix_href, content)
        if changed:
            html_path.write_text(new_content, encoding="utf-8")
        for tag in img_re.findall(content):
            for name, _, value in IMAGE_ATTR_RE.findall(tag):
                if name.strip().startswith("srcset"):
                    images = [parts[0] for parts in srcset_candidates(value)]
                else:
                    images = [value.strip()]
                for image in images:
                    if re.match(r'^(?:[a-z][a-z0-9+.-]*:|//|#)', image, re.I):
                        continue
                    path = re.match(r'^([^?#]*)', image).group(1)
                    joined = posixpath.normpath(posixpath.join(posixpath.dirname(rel_html), unquote(path)))
                    if not (site_dir / joined).is_file():
                        errors.append(f"{rel_html}: broken image {image!r}")

    if errors:
        sys.exit("\n".join([f"{site_dir.relative_to(ROOT)}:"] + errors))


def mermaid_src(site_root_rel: str) -> str:
    """Where the site's one copy of Mermaid is, relative to a book's
    mermaid-init.js: one level up to the version root, then site_root_rel
    to the site root ("" for main, "../" for a release)."""
    return f"../{site_root_rel}{MERMAID}"


def vendored_mermaid() -> Path:
    """The vendored Mermaid build, after checking it against vendor/SHA256SUMS."""
    vendor = WEBSITE_DIR / "vendor"
    sums = {}
    for line in (vendor / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split(maxsplit=1)
        sums[name.lstrip("*")] = digest
    path = vendor / MERMAID
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if sums.get(MERMAID) != digest:
        raise ValueError(f"{path.relative_to(ROOT)}: sha256 {digest} does not match vendor/SHA256SUMS")
    return path


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def releases(root: Path) -> dict[str, str]:
    """The release tags, newest first, each with its commit. Both annotated
    and lightweight tags count; other refs do not."""
    names = git(root, "tag", "--list", "v*", "--sort=-version:refname").splitlines()
    return {name: git(root, "rev-parse", f"refs/tags/{name}^{{commit}}")
            for name in names if TAG_RE.fullmatch(name)}


def page_sources(outline: Outline) -> dict[str, str]:
    """The source file of each page of a book, by its path in the book. A
    stub page has none."""
    return {html_path(page.staged_path): page.repo_path for page in outline.pages() if page.exists}


def release_tags(tags: dict[str, str]) -> list[str]:
    """Build full books when the release contains a documentation outline."""
    eligible = []
    for tag, commit in tags.items():
        if subprocess.run(["git", "-C", ROOT, "cat-file", "-e",
                           f"{commit}:docs/OUTLINE.md"], capture_output=True).returncode == 0:
            eligible.append(tag)
            if len(eligible) == MAX_VERSIONS:
                break
    return eligible


def extract_tree(tag: str, dest: Path) -> None:
    """Write the tree of a tag into dest without touching the working tree."""
    dest.mkdir(parents=True)
    archive = subprocess.Popen(
        ["git", "-C", str(ROOT), "archive", "--format=tar", tag], stdout=subprocess.PIPE
    )
    assert archive.stdout is not None
    subprocess.run(["tar", "-x", "-f", "-", "-C", str(dest)], stdin=archive.stdout, check=True)
    archive.stdout.close()
    if archive.wait() != 0:
        raise RuntimeError(f"git archive {tag} failed")


def stub_markdown(
    page: PageEntry, counterpart: PageEntry, outline: Outline, other_lang: str
) -> str:
    """Page for an entry whose file does not exist in this language: the
    title, a sentence saying so, and links to the other language's page and
    to the page named by `see:`."""
    strings = STRINGS[outline.lang]
    other = cross_book_relpath(
        other_lang, html_path(counterpart.staged_path), outline.lang, page.staged_path
    )
    lines = [f"# {page.title}", "", strings["stub"].format(other=other)]
    if page.see:
        see = next(p for p in outline.pages() if p.repo_path == page.see)
        lines.append(strings["see"].format(
            title=see.title, see=posix_relpath(see.staged_path, page.staged_path)
        ))
    return "\n".join(lines) + "\n"


def build_book(
    src: Source,
    outline: Outline,
    other: Outline | None,
    book_dir: Path,
    work_dir: Path,
    site_url: str,
    switcher_config: dict,
) -> tuple[dict[str, tuple[str, str]], set[str]]:
    """Build the book of one language of one version from src into book_dir.

    other is the outline of the other language of this version, if any: its
    pages receive links that leave this book, and its existing pages are
    where this book's stubs point. Returns the figure index and the SVGs the
    book uses, for verification.
    """
    lang = outline.lang
    strings = STRINGS[lang]
    book_title = outline.title
    if src.ref != "main":
        book_title = strings["versioned_title"].format(title=book_title, ref=src.ref)
    all_pages = outline.pages()
    links = Links(lang, {page.repo_path: page.staged_path for page in all_pages})
    counterparts: dict[str, PageEntry] = {}
    if other is not None:
        links = Links(
            lang,
            links.own,
            other.lang,
            {page.repo_path: page.staged_path for page in other.pages() if page.exists},
        )
        counterparts = {
            page.repo_path: theirs for page, theirs in zip(all_pages, other.pages())
        }

    src_dir = work_dir / "src"

    if work_dir.exists():
        shutil.rmtree(work_dir)
    if book_dir.exists():
        shutil.rmtree(book_dir)
    src_dir.mkdir(parents=True)

    real_pages = [page for page in all_pages if page.exists]
    raw_texts = {
        page.repo_path: (src.root / page.repo_path).read_text(encoding="utf-8")
        for page in real_pages
    }

    # Pass 1: Index all figures in reading order
    fig_index: dict[str, tuple[str, str]] = {}
    fig_counters: dict[int, int] = {}
    referenced_svgs: set[str] = set()

    for page in real_pages:
        for fig_id, svg_name in scan_figures_in_markdown(raw_texts[page.repo_path]):
            if fig_id in fig_index:
                raise ValueError(f"Duplicate figure id: {fig_id}")
            svg_src = src.root / "docs" / "figures" / "svg" / svg_name
            if not svg_src.is_file():
                raise FileNotFoundError(
                    f"{page.repo_path}: missing SVG {svg_src.relative_to(src.root)} (run `make figures`)"
                )
            fig_counters[page.part_num] = fig_counters.get(page.part_num, 0) + 1
            fig_index[fig_id] = (
                f"{page.part_num}.{fig_counters[page.part_num]}",
                page.staged_path,
            )
            referenced_svgs.add(svg_name)

    # Copy referenced SVGs into src/figures/svg/
    if referenced_svgs:
        svg_dest_dir = src_dir / "figures" / "svg"
        svg_dest_dir.mkdir(parents=True, exist_ok=True)
        for svg_name in sorted(referenced_svgs):
            shutil.copy2(
                src.root / "docs" / "figures" / "svg" / svg_name,
                svg_dest_dir / svg_name,
            )

    # Pass 2: Stage transformed Markdown files, and stubs for missing ones
    assets: set[str] = set()
    for page in all_pages:
        if page.exists:
            rendered = transform_markdown(
                raw_texts[page.repo_path],
                page.repo_path,
                page.staged_path,
                fig_index,
                links,
                src,
                assets,
            )
        else:
            rendered = stub_markdown(page, counterparts[page.repo_path], outline, links.other_lang)
        dest = src_dir / page.staged_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(rendered, encoding="utf-8")

    for asset in sorted(assets):
        dest = src_dir / asset
        if dest.exists():
            raise FileExistsError(f"image {asset} collides with a page of the book")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src.root / asset, dest)

    # Generate chapter overview landing pages
    for ch in outline.chapters():
        dest = src_dir / ch.staged_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(sitepages.chapter_markdown(lang, ch.title, [
            (page.title, posix_relpath(page.staged_path, ch.staged_path), page.summary)
            for page in ch.pages]), encoding="utf-8")

    # Copy custom CSS, and the menu-bar switches with this book's settings
    for asset in THEME_FILES:
        shutil.copy2(WEBSITE_DIR / asset, work_dir / asset)
    # Like the theme, the site branding comes from the current tree for all releases.
    for name, source in BRAND.items():
        shutil.copy2(ROOT / "design" / source, src_dir / name)
    # A theme folder with only favicon.png makes mdBook drop its own
    # favicon.svg, so browsers show ours.
    (work_dir / "theme").mkdir()
    shutil.copy2(ROOT / "design" / FAVICON, work_dir / "theme" / "favicon.png")
    (work_dir / "version-switcher.js").write_text(
        f"const docsBook = {json.dumps(switcher_config, ensure_ascii=False)};\n"
        + (WEBSITE_DIR / "version-switcher.js").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    # The site keeps one copy of Mermaid at its root: one level above this
    # book, plus the way from the version root to the site root.
    (work_dir / "mermaid-init.js").write_text(
        f"const mermaidScript = {json.dumps(mermaid_src(switcher_config['siteRoot']))};\n"
        + (WEBSITE_DIR / "mermaid-init.js").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    # Write SUMMARY.md. Each part is a draft chapter (it has no page of its
    # own) so that mdBook renders a fold toggle for it; `# Part` headings
    # cannot be folded.
    intro = outline.intro
    summary_lines = [
        "# Summary",
        "",
        f"[{intro.title}]({intro.staged_path})",
        "",
    ]
    for part in outline.parts:
        summary_lines.append(f"- [{part.title}]()")
        for page in part.pages:
            summary_lines.append(f"  - [{page.title}]({page.staged_path})")
        for ch in part.chapters:
            summary_lines.append(f"  - [{ch.title}]({ch.staged_path})")
            for page in ch.pages:
                summary_lines.append(f"    - [{page.title}]({page.staged_path})")
    summary_lines.append("")
    (src_dir / "SUMMARY.md").write_text("\n".join(summary_lines), encoding="utf-8")

    book_toml = f'''[book]
title = "{book_title}"
authors = ["Takeru Hayasaka"]
language = "{lang}"
src = "src"

[build]
build-dir = "{book_dir}"
create-missing = false

[output.html]
no-section-label = true
site-url = "{site_url}"
git-repository-url = "{REPO_URL}"
additional-css = ["custom.css", "home.css", "labs.css"]
additional-js = ["version-switcher.js", "sidebar-fold.js", "reader.js", "lab-models.js", "labs.js", "figures.js", "mermaid-init.js"]
theme = "theme"
default-theme = "light"
preferred-dark-theme = "navy"

[output.html.fold]
enable = true
level = 1

[output.html.search]
enable = true
limit-results = 30
'''
    (work_dir / "book.toml").write_text(book_toml, encoding="utf-8")

    subprocess.run(["mdbook", "build", str(work_dir)], check=True)

    stubs = len(all_pages) - len(real_pages)
    print(
        f"mdBook build complete: {len(real_pages)} pages, {stubs} stubs, "
        f"{len(fig_index)} figures -> {book_dir.relative_to(ROOT)}/"
    )
    return fig_index, referenced_svgs


META_DESCRIPTION_RE = re.compile(r'<meta\s+name="description"\s+content="[^"]*"\s*/?>')
HEAD_CLOSE_RE = re.compile(r'([ \t]*)</head>')


def inject_page_metadata(
    version_dir: Path, outlines: dict[str, Outline], page_map: list[dict]
) -> None:
    """Inject per-page meta description and hreflang alternate links into built HTML."""
    for lang, outline in outlines.items():
        other_langs = [other for other in outlines if other != lang]
        other_lang = other_langs[0] if other_langs else ""
        targets: dict[str, str] = {}
        if other_lang:
            for row in page_map:
                if lang in row and other_lang in row:
                    targets[row[lang]] = row[other_lang]

        entries: list[tuple[str, str, str]] = []
        for page in outline.pages():
            current_html = html_path(page.staged_path)
            description = page.summary or outline.title
            entries.append((current_html, description, targets.get(current_html, "")))
            if current_html == "intro.html":
                other_index = "index.html" if current_html in targets else ""
                entries.append(("index.html", description, other_index))
        for ch in outline.chapters():
            current_html = html_path(ch.staged_path)
            description = ch.title or outline.title
            entries.append((current_html, description, targets.get(current_html, "")))

        book_dir = version_dir / lang
        for current_html, description, other_html in entries:
            file_path = book_dir / current_html
            if not file_path.is_file():
                continue
            content = file_path.read_text(encoding="utf-8")
            head_match = HEAD_CLOSE_RE.search(content)
            if not head_match:
                continue
            head = content[:head_match.start()]
            tail = content[head_match.start():]
            meta_tag = f'<meta name="description" content="{html.escape(description, quote=True)}">'
            head_tags: list[str] = []
            if META_DESCRIPTION_RE.search(head):
                head = META_DESCRIPTION_RE.sub(lambda _: meta_tag, head, count=1)
            else:
                head_tags.append(meta_tag)
            if other_lang and other_html:
                self_href = html.escape(posixpath.basename(current_html), quote=True)
                rel_other = html.escape(
                    cross_book_relpath(other_lang, other_html, lang, current_html),
                    quote=True,
                )
                head_tags.append(f'<link rel="alternate" hreflang="{lang}" href="{self_href}">')
                head_tags.append(f'<link rel="alternate" hreflang="{other_lang}" href="{rel_other}">')
            if head_tags:
                base_indent = head_match.group(1)
                tag_indent = base_indent + "    " if base_indent else ""
                head += "".join(f"{tag_indent}{tag}\n" for tag in head_tags)
            file_path.write_text(head + tail, encoding="utf-8")


def build_version(
    src: Source, version_dir: Path, work_dir: Path, site_url: str, site_root_rel: str,
    strict: bool,
) -> list[str]:
    """Build every language of one version into version_dir/<lang>/, with the
    version's page map and root page. Returns the languages built.

    site_url is the URL path of version_dir; site_root_rel is the site root
    relative to version_dir ("" for main).
    """
    outlines = {lang: parse_outline(src.root, lang) for lang in LANGS if has_outline(src.root, lang)}
    if "ja" not in outlines:
        raise FileNotFoundError("docs/OUTLINE.md is missing")
    if "en" in outlines:
        parity.run(src.root, strict, src.ref)
    check_files(outlines)

    page_map = sitepages.page_map(outlines)
    if version_dir.exists():
        shutil.rmtree(version_dir)
    books = {}
    for lang, outline in outlines.items():
        other = next((o for o in outlines.values() if o is not outline), None)
        config = {
            "version": src.ref,
            "commit": src.commit,
            "lang": lang,
            "languages": list(outlines),
            "siteRoot": site_root_rel,
            "pages": sitepages.switch_targets(page_map, lang),
            "sources": page_sources(outline),
        }
        books[lang] = build_book(
            src, outline, other, version_dir / lang, work_dir / lang,
            f"{site_url}{lang}/", config,
        )
    inject_page_metadata(version_dir, outlines, page_map)
    normalize_and_verify_built_site(version_dir, books)
    for lang, (_, svgs) in books.items():
        adapt_searcher(version_dir / lang / "searcher.js")
        version_asset_urls(version_dir / lang, svgs)
    sitepages.write_version_files(version_dir, src.ref, list(outlines), page_map)
    return list(outlines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--all-versions",
        action="store_true",
        help="also build the books of the newest release tags",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="fail when the language parity report lists any difference",
    )
    args = parser.parse_args()

    site_url = os.environ.get("MDBOOK_SITE_URL", "/")
    if not site_url.endswith("/"):
        site_url += "/"
    head = git(ROOT, "rev-parse", "HEAD")
    tags = releases(ROOT) if args.all_versions else {}
    site_dir = ROOT / "build" / "site"
    versions_dir = ROOT / "build" / "versions"

    if site_dir.exists():
        shutil.rmtree(site_dir)
    try:
        languages = build_version(
            Source(ROOT, "main", head), site_dir, ROOT / "build" / "mdbook-work", site_url, "",
            args.strict,
        )
    except (ValueError, FileNotFoundError) as exc:
        sys.exit(str(exc))
    versions = [{"version": "main", "commit": head, "label": MAIN_LABEL, "path": "", "languages": languages}]
    main_outlines = {lang: parse_outline(ROOT, lang) for lang in languages}
    sources = {lang: page_sources(outline) for lang, outline in main_outlines.items()}
    shutil.copy2(vendored_mermaid(), site_dir / MERMAID)

    if versions_dir.exists():
        shutil.rmtree(versions_dir)
    for tag in release_tags(tags):
        tree = versions_dir / tag / "tree"
        extract_tree(tags[tag], tree)
        try:
            languages = build_version(
                Source(tree.resolve(), tag, tags[tag]), site_dir / tag, versions_dir / tag / "mdbook-work",
                f"{site_url}{tag}/", "../", args.strict,
            )
        except (Exception, SystemExit) as exc:
            # A release whose docs this script can no longer build must not
            # keep main from deploying: leave it out and say so.
            print(f"::warning::skipping {tag}: {exc}", flush=True)
            shutil.rmtree(site_dir / tag, ignore_errors=True)
            continue
        finally:
            shutil.rmtree(tree, ignore_errors=True)
        versions.append({"version": tag, "commit": tags[tag], "label": tag, "path": f"{tag}/", "languages": languages})

    built = {v["version"] for v in versions}
    (site_dir / "404.html").write_text(sitepages.not_found_page(
        site_url, sources,
        [tag for tag in tags if tag not in built],
        (WEBSITE_DIR / "not-found.js").read_text(encoding="utf-8"),
    ), encoding="utf-8")
    order = {name: i for i, name in enumerate(tags)}
    versions.sort(key=lambda row: order.get(row["version"], -1))
    (site_dir / "versions.json").write_text(
        json.dumps(versions, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    abs_url = sitepages.absolute_site_url(site_url)
    (site_dir / "llms.txt").write_text(
        sitepages.llms_txt(site_url, main_outlines), encoding="utf-8"
    )
    (site_dir / "sitemap.xml").write_text(
        sitepages.sitemap_xml(site_url, main_outlines), encoding="utf-8"
    )
    (site_dir / "robots.txt").write_text(
        f"User-agent: *\nAllow: /\nSitemap: {abs_url}sitemap.xml\n", encoding="utf-8"
    )
    (site_dir / ".nojekyll").write_text("", encoding="utf-8")
    print(f"Versions: {', '.join(v['version'] for v in versions)}")


if __name__ == "__main__":
    main()
