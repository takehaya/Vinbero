"""Share rendered articles between revisions on a static Pages deployment.

Use only objects reachable from the published commit. No checkout, execution
of historical build scripts, API credentials, or client-side Markdown parser.
A permalink loads its revision's catalogue and the requested article only.

Only commits on the first-parent line of the published commit whose tree has
docs/OUTLINE.md get permalinks: main moves by merge commits, and the books
start with the outline.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import html
import json
import re
import subprocess
from functools import lru_cache
from pathlib import Path

from outline import LANGS, OUTLINE_FILES, parse_outline, parse_text
from sitepages import redirect_page, root_page

TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)")
REPO_URL = "https://github.com/takehaya/Vinbero"
# Trees that hold the published pages, and the images those pages show.
# Never glob them for pages: only the paths in the current outlines are read.
SOURCE_TREES = ("docs", "examples", "sdk", "design")
IMAGE_TYPES = (".png", ".jpg", ".jpeg", ".gif", ".svg")
IMAGES = re.compile(r"(?:docs|examples|sdk|design)/.+\.(?:png|jpe?g|gif|svg)")

# Apply mdBook's palette before the first paint, including while the reader
# fetches the article. book.js expects the selected theme to be the only one
# already present on <html> when it takes over.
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


def git(root: Path, *args: str) -> str:
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def releases(root: Path) -> dict[str, str]:
    """Resolve both annotated and lightweight tags. Ignore non-release refs."""
    names = git(root, "tag", "--list", "v*", "--sort=-version:refname").splitlines()
    return {name: git(root, "rev-parse", f"refs/tags/{name}^{{commit}}")
            for name in names if TAG.fullmatch(name)}


def public_pages(root: Path, revisions: list[str] = ()) -> dict[str, dict[str, str]]:
    """Map source names to stable public paths: the pages of the current
    outlines in book order, then those that only the outlines of the given
    revisions list, so that a page taken out of the books keeps its
    permalinks. Never glob old trees for pages."""
    pages = {lang: {page.repo_path: page.staged_path[:-3] + ".html"
                    for page in parse_outline(root, lang).pages()}
             for lang in LANGS}
    seen = set()
    for sha in revisions:
        for lang, name in OUTLINE_FILES.items():
            try:
                oid = git(root, "rev-parse", "--verify", "--quiet", f"{sha}:{name}")
            except subprocess.CalledProcessError:
                continue
            if oid in seen:
                continue
            seen.add(oid)
            blob = subprocess.check_output(["git", "-C", root, "cat-file", "blob", oid]).decode()
            for page in parse_text(blob, lang, lambda path: True).pages():
                pages[lang].setdefault(page.repo_path, page.staged_path[:-3] + ".html")
    return pages


def archived_revisions(root: Path, head: str, full_history: bool) -> list[str]:
    """The commits that get permalinks, newest first: HEAD and, with
    full_history, the commits on its first-parent line whose tree has the
    Japanese outline. Only commits in this build's ancestry can be
    selected. Never publish local branches, PR-only refs, or objects named
    by a visitor. HEAD may lack a committed outline in a local build."""
    if not full_history:
        return [head]
    return [sha for sha in git(root, "rev-list", "--first-parent", head).splitlines()
            if sha == head or subprocess.run(
                ["git", "-C", root, "cat-file", "-e", f"{sha}:{OUTLINE_FILES['ja']}"],
                capture_output=True).returncode == 0]


def snapshot(root: Path, sha: str, approved: set[str]) -> dict[str, str]:
    """Return only allowed regular files. A symlink is not a document."""
    rows = git(root, "ls-tree", "-r", sha, "--", *SOURCE_TREES)
    result = {}
    for row in rows.splitlines():
        entry, path = row.split("\t", 1)
        mode, _, oid = entry.split()
        if mode not in ("100644", "100755"):
            continue
        if path in approved or IMAGES.fullmatch(path):
            result[path] = oid
    return result


def write_json(path: Path, obj: object) -> None:
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n")


def content_id(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()


def render_articles(articles: dict[str, str], work: Path, store: Path) -> None:
    """Render each distinct text once with the site's pinned Markdown engine.

    The temporary theme emits just an article. Disable includes, search,
    printing, and the normal book chrome for this intermediate build.
    """
    src = work / "src"
    src.mkdir(parents=True)
    (work / "theme").mkdir()
    (work / "theme/index.hbs").write_text("{{{ content }}}")
    (work / "book.toml").write_text("""
[build]
use-default-preprocessors = false
[output.html]
[output.html.search]
enable = false
[output.html.print]
enable = false
""")
    summary = ["# Articles"]
    for key, markdown in articles.items():
        (src / f"{key}.md").write_text(markdown)
        summary.append(f"- [Article]({key}.md)")
    (src / "SUMMARY.md").write_text("\n".join(summary) + "\n")
    subprocess.run(["mdbook", "build", str(work)], check=True)
    for key in articles:
        body = (work / "book" / f"{key}.html").read_text()
        if "<!DOCTYPE" in body[:50]:
            raise ValueError("Expected an article fragment, got a full book")
        write_json(store / f"{key}.json", body)


def reader_layout(index: Path) -> dict:
    """Reuse the current book's toolbar, theme and fingerprinted assets."""
    page = index.read_text()
    body = page[page.index('<input type="checkbox" id="sidebar-toggle-anchor"'):page.index("<main>")]
    body = re.sub(r"<(script|noscript)\b.*?</\1>", "", body, flags=re.S)
    body = re.sub(r'<div id="search-wrapper".*', '', body, flags=re.S)
    if "<script" in body or "search-wrapper" in body:
        raise ValueError("Cannot extract archive toolbar")
    return {
        "body": body + '<div id="content" class="content"><main></main></div></div></div>',
        "styles": [url for url in re.findall(r'<link rel="stylesheet" href="([^"]+)"', page)
                   if url not in EARLY_STYLES],
        "scripts": re.findall(r'<script src="((?:clipboard.min|highlight|book|version-switcher|sidebar-fold|figures|mermaid-init)\.js[^"]*)"', page),
    }


def entry(lang: str, url: str, label: str, sha: str, title: str, source: str,
          site_root: str, script: str) -> str:
    """Small static entry point, including a pinned fallback without JS."""
    depth = url.count("/")
    prefix = "../" * (depth + 1) + site_root
    styles = "".join(f'<link rel="stylesheet" href="{prefix}{lang}/{name}">' for name in EARLY_STYLES)
    repo = f"{REPO_URL}/blob/{sha}/{source}"
    msg = "この版を GitHub で読む" if lang == "ja" else "Read this revision on GitHub"
    return f"""<!doctype html>
<html lang="{lang}" class="sidebar-hidden archived"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><meta name="color-scheme" content="light dark">
<meta name="theme-color" content="">
{THEME_INIT}
{styles}
<style>#fallback{{max-width:820px;margin:4em auto;padding:0 20px}}
#fallback a{{color:inherit;text-decoration:underline}}</style>
<link rel="icon" href="{prefix}{lang}/favicon.png">
<title>{html.escape(title)} · {label[:12]} · Vinbero</title>
<script defer src="{prefix}{script}" data-version="{label}" data-commit="{sha}"
 data-root="{prefix}" data-page="{url}"></script></head>
<body><div id="fallback"><p>{html.escape(title)}</p><a href="{repo}">{msg}</a></div></body></html>"""


def write_reader(site: Path, folder: str, label: str, sha: str, data: dict,
                 script: str, short: bool = False) -> None:
    books = data["books"]
    version_dir = site / folder
    version_dir.mkdir(parents=True)
    (version_dir / "index.html").write_text(root_page(list(books)))
    write_json(version_dir / "archive.json", data)
    for lang, pages in books.items():
        book = version_dir / lang
        for url, (title, source, _) in pages.items():
            dest = book / url
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(entry(lang, url, label, sha, title, source,
                                  "../" * len(Path(folder).parts), script))
        (book / "index.html").write_text((book / "intro.html").read_text())
    if short:
        # Keep user-facing short routes separate from permanent full-SHA links.
        alias = version_dir.with_name(sha[:8])
        for page in version_dir.rglob("*.html"):
            rel = page.relative_to(version_dir)
            dest = alias / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            target = "../" * len(rel.parts) + sha + "/" + rel.as_posix()
            dest.write_text(redirect_page(target))


def build_archive(root: Path, site: Path, work: Path, head: str,
                  tags: dict[str, str], built: set[str], full_history: bool,
                  prepare, scan_figures) -> list[dict]:
    store = site / "history"
    store.mkdir()
    revisions = archived_revisions(root, head, full_history)
    public = public_pages(root, revisions)
    allowed = set(OUTLINE_FILES.values()).union(*public.values())
    articles = {}
    rendered = {}
    commits = {}
    script = (root / "docs/website/archive.js").read_text()
    for lang in LANGS:
        if (site / lang / "index.html").exists():
            write_json(store / f"{lang}.json", reader_layout(site / lang / "index.html"))
    asset = f"history/reader-{content_id(script)[:12]}.js"
    (site / asset).write_text(script)
    prefixes = Counter(sha[:8] for sha in revisions)
    tag_commits = set(tags.values())
    tagged_books = {}

    @lru_cache(maxsize=None)
    def text(oid: str) -> str:
        return subprocess.check_output(["git", "-C", root, "cat-file", "blob", oid]).decode()

    @lru_cache(maxsize=None)
    def outline(oid: str, lang: str):
        return parse_text(text(oid), lang, allowed.__contains__)

    for sha in revisions:
        files = snapshot(root, sha, allowed)
        books = {}
        parts = {}
        figures = {}
        counterparts = {}
        outlines = {lang: outline(files[path], lang) for lang, path in OUTLINE_FILES.items()
                    if path in files}
        for lang, paths in public.items():
            pages = {}
            book = outlines.get(lang)
            ordered = book.pages() if book else []
            numbers = {page.repo_path: page.part_num for page in ordered}
            counts = Counter()
            for path in dict.fromkeys([*numbers, *paths]):
                if path not in paths:
                    continue
                url = paths[path]
                oid = files.get(path)
                # The revision's own outline comes first: a page that only an
                # older outline lists never replaces a page at the same URL.
                if not oid or url in pages:
                    continue
                key = (lang, oid)
                if key not in rendered:
                    raw = text(oid)
                    heading = re.search(r"^# (.+)", raw, re.M)
                    title = re.sub(r"<[^>]+>|`", "", heading[1]) if heading else url[:-5]
                    markdown = prepare(raw, lang)
                    digest = content_id(markdown)
                    articles[digest] = markdown
                    rendered[key] = (title.strip(), digest, scan_figures(raw))
                title, digest, labels = rendered[key]
                pages[url] = (title, path, digest)
                part = numbers.get(path, 0)
                for fig, _ in labels:
                    counts[part] += 1
                    figures.setdefault(lang, {})[fig] = [url, f"{part}.{counts[part]}"]
            if not pages:
                continue
            if "intro.html" not in pages:
                title = "この版のドキュメント" if lang == "ja" else "Documentation in this version"
                pages = {"intro.html": (title, "README.md", ""), **pages}
            if book:
                chapters = {}
                for chapter in book.chapters():
                    rows = [f"# {chapter.title}", ""]
                    for item in chapter.pages:
                        if item.repo_path in paths and item.repo_path in files:
                            rows.append(f"- [{item.title}](../{item.repo_path})  \n  {item.summary}")
                    md = "\n".join(rows) + "\n"
                    key = content_id(md)
                    articles[key] = md
                    chapter_url = chapter.staged_path[:-3] + ".html"
                    first = next((i.repo_path for i in chapter.pages if i.repo_path in paths and i.repo_path in files), None)
                    if first:
                        chapters[first] = (chapter_url, (chapter.title, OUTLINE_FILES[lang], key))
                # Put the part title above its first published page or chapter.
                # The outline and the available translations depend on the revision.
                remaining = {part.number: part.title for part in book.parts}
                sequence = {}
                for url, info in pages.items():
                    part = numbers.get(info[1])
                    if part in remaining:
                        first_url = chapters[info[1]][0] if info[1] in chapters else url
                        parts.setdefault(lang, {})[first_url] = remaining.pop(part)
                    if info[1] in chapters:
                        chapter_url, chapter_row = chapters[info[1]]
                        sequence[chapter_url] = chapter_row
                    sequence[url] = info
                pages = sequence
            print_title = "印刷用ページ" if lang == "ja" else "Print this book"
            pages["print.html"] = (print_title, "README.md", "")
            books[lang] = pages
        if not books:
            continue
        diagrams = {}
        for path, oid in files.items():
            if not path.endswith(IMAGE_TYPES):
                continue
            dest = store / (oid + Path(path).suffix)
            if not dest.exists():
                dest.write_bytes(subprocess.check_output(["git", "-C", root, "cat-file", "blob", oid]))
            diagrams[Path(path).name] = dest.name
        if len(outlines) == 2 and outlines["ja"].shape() == outlines["en"].shape():
            for ja, en in zip(outlines["ja"].pages(), outlines["en"].pages()):
                a = public["ja"].get(ja.repo_path)
                b = public["en"].get(en.repo_path)
                if a != b and a in books.get("ja", {}) and b in books.get("en", {}):
                    counterparts.setdefault("ja", {})[a] = b
                    counterparts.setdefault("en", {})[b] = a
        data = {"books": books, "parts": parts, "diagrams": diagrams, "figures": figures, "translations": counterparts}
        write_reader(site, f"commit/{sha}", sha, sha, data, asset, prefixes[sha[:8]] == 1)
        commits[sha] = list(books)
        if sha in tag_commits:
            tagged_books[sha] = data
    if head not in commits:
        raise ValueError("No published articles for HEAD")
    render_articles(articles, work, store)
    write_json(site / "commits.json", commits)
    legacy = []
    for tag, sha in tags.items():
        if tag in built or sha not in tagged_books:
            continue
        data = tagged_books[sha]
        write_reader(site, tag, tag, sha, data, asset)
        legacy.append({"version": tag, "label": tag, "commit": sha, "path": tag + "/",
                       "archive": True, "languages": list(data["books"])})
    print(f"Archive: {len(commits)} commits, {len(articles)} unique articles, "
          f"{len(legacy)} additional releases")
    return legacy
