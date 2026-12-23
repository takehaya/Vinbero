#!/usr/bin/env python3
"""Unit tests for the documentation site builder in docs/website/."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
WEBSITE_DIR = ROOT / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import build  # noqa: E402
import parity  # noqa: E402
from outline import derive_staged_path  # noqa: E402


class TestWebsiteBuild(unittest.TestCase):
    def test_both_languages_of_a_page_share_its_path_in_the_book(self):
        cases = {
            "docs/design/ja/vrf.md": "vrf.md",
            "docs/design/en/vrf.md": "vrf.md",
            "examples/README.md": "examples.md",
            "examples/README.ja.md": "examples.md",
            "examples/end-dt2/README.ja.md": "examples/end-dt2.md",
            "examples/interop-clab/scenarios/evpn-2site/README.md":
                "examples/interop-clab/scenarios/evpn-2site.md",
            "sdk/README.ja.md": "sdk.md",
            "sdk/cplane-route-api.ja.md": "sdk/cplane-route-api.md",
            "sdk/cplane-route-api.md": "sdk/cplane-route-api.md",
            "sdk/go/cplane/README.md": "sdk/go/cplane.md",
        }
        for repo_path, staged in cases.items():
            self.assertEqual(derive_staged_path(repo_path), staged, repo_path)

    def test_outlines_pair_each_page_with_its_translation(self):
        # The path convention of the documentation: docs/design/<lang>/X.md,
        # D/README.md and D/README.ja.md, D/name.md and D/name.ja.md.
        ja = build.parse_outline(ROOT, "ja")
        en = build.parse_outline(ROOT, "en")
        self.assertEqual(ja.shape(), en.shape())
        for jp, ep in zip(ja.pages(), en.pages()):
            if ep.repo_path.startswith(("docs/design/en/", "docs/en/")):
                expected = ep.repo_path.replace("/en/", "/ja/", 1)
            else:
                expected = ep.repo_path[:-len(".md")] + ".ja.md"
            self.assertEqual(jp.repo_path, expected)
            self.assertEqual(jp.staged_path, ep.staged_path)

    def test_every_page_exists_in_both_languages(self):
        # A page added or changed in one language needs the other one too.
        missing = [page.repo_path for lang in ("ja", "en")
                   for page in build.parse_outline(ROOT, lang).pages() if not page.exists]
        self.assertEqual(missing, [])

    def test_code_and_config_links_go_to_github_at_the_book_ref(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "examples/end").mkdir(parents=True)
            (root / "examples/end/README.md").write_text("# End\n", encoding="utf-8")
            (root / "examples/end/setup.sh").write_text("", encoding="utf-8")
            (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/test.yaml").write_text("", encoding="utf-8")
            links = build.Links(lang="en", own={"examples/end/README.md": "examples/end.md"})
            for ref in ("main", "v1.2.3"):
                src = build.Source(root, ref)
                rewrite = lambda target: build.rewrite_link_target(  # noqa: E731
                    target, "examples/end/README.md", "examples/end.md", links, src)
                self.assertEqual(rewrite("setup.sh#L3"), f"{build.REPO_URL}/blob/{ref}/examples/end/setup.sh#L3")
                self.assertEqual(rewrite("../../.github/workflows/test.yaml"),
                                 f"{build.REPO_URL}/blob/{ref}/.github/workflows/test.yaml")
                # A directory is code too, even when its README is a page of the book.
                self.assertEqual(rewrite("./"), f"{build.REPO_URL}/tree/{ref}/examples/end")
                self.assertEqual(rewrite("README.md#topology"), "end.md#topology")
                with self.assertRaisesRegex(FileNotFoundError, "broken relative link"):
                    rewrite("teardown.sh")
                with self.assertRaisesRegex(ValueError, "escapes repository root"):
                    rewrite("../../../outside.md")

    def test_links_to_the_other_language_go_to_its_book(self):
        root = build.Source(ROOT, "main")
        ja_links = build.Links(
            lang="ja",
            own={"examples/end/README.ja.md": "examples/end.md"},
            other_lang="en",
            other={"docs/design/en/vrf.md": "vrf.md"},
        )
        link = build.rewrite_link_target(
            "../../docs/design/en/vrf.md#overview", "examples/end/README.ja.md",
            "examples/end.md", ja_links, root)
        self.assertEqual(link, "../../en/vrf.html#overview")

    def test_language_link_next_to_the_title_is_dropped(self):
        cases = {
            "# SRv6 End Playground\n\n*(English: [README.md](./README.md))*\n\nBody.\n":
                "# SRv6 End Playground\n\nBody.\n",
            "# evpn-2site\n\n*(日本語: [README.ja.md](./README.ja.md))*\n\nBody.\n":
                "# evpn-2site\n\nBody.\n",
            "*(English: [README.md](./README.md))*\n\n# sdk\n\nBody.\n": "# sdk\n\nBody.\n",
            "# vrf\n\n*(日本語: [vrf.md](../ja/vrf.md))*\n\nBody.\n": "# vrf\n\nBody.\n",
        }
        links = build.Links(lang="ja", own={})
        src = build.Source(ROOT, "main")
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(build.strip_language_toggle(text), expected)
                rendered = build.transform_markdown(text, "examples/x/README.md", "examples/x.md", {}, links, src)
                self.assertNotIn("README", rendered)

    def test_language_link_in_the_body_stays(self):
        for text in (
            "# Title\n\nFirst paragraph.\n\n*(English: [README.md](./README.md))*\n",
            "# Title\n\nEnglish: see [the guide](guide.md) for more.\n",
            "# Intro\n\nEnglish: see [the guide](guide.md).\n",
            "# Intro\n\n*(English: see [the guide](guide.md))*\n",
            "# Intro\n\n[English API reference](guide.md)\n",
            "[日本語](README.ja.md)\n\n# sdk\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(build.strip_language_toggle(text), text)

    def test_mermaid_blocks_become_escaped_pre_elements(self):
        text = (
            "# Title\n\n```mermaid\nflowchart LR\n    A[\"a<br/>b & c\"] -->|x| B\n```\n\n"
            "```text\n```mermaid\n```\n"
        )
        links = build.Links(lang="en", own={})
        src = build.Source(ROOT, "main")
        for rendered in (
            build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src),
            build.archive_markdown(text, "en"),
        ):
            self.assertIn(
                '<pre class="mermaid">\nflowchart LR\n    A["a&lt;br/&gt;b &amp; c"] --&gt;|x| B\n</pre>',
                rendered,
            )
            self.assertNotIn("```mermaid\nflowchart", rendered)
            # A fence that only shows Mermaid syntax stays a code block.
            self.assertIn("```text\n```mermaid\n```", rendered)

    def test_open_or_indented_mermaid_fences(self):
        links = build.Links(lang="en", own={})
        src = build.Source(ROOT, "main")
        # A fence that is never closed keeps its text, as any open fence does.
        text = "# Title\n\n```mermaid\ngraph LR\n    A --> B\n"
        for rendered in (
            build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src),
            build.archive_markdown(text, "en"),
        ):
            self.assertIn("```mermaid\ngraph LR\n    A --> B\n", rendered)
            self.assertNotIn("<pre", rendered)
        # A diagram in a list item stays in the item.
        text = "- Item\n\n  ~~~mermaid\n  graph LR\n    A --> B\n  ~~~\n"
        rendered = build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src)
        self.assertIn('  <pre class="mermaid">\n  graph LR\n    A --&gt; B\n  </pre>', rendered)

    def test_images_are_copied_into_the_book(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "design").mkdir()
            (root / "design/prime.png").write_bytes(b"png")
            (root / "docs/en").mkdir(parents=True)
            src = build.Source(root, "main")
            links = build.Links(lang="en", own={})
            text = (
                '<img src="../../design/prime.png" alt="">\n\n'
                '![Mark](../../design/prime.png "Vinbero")\n\n'
                '`<img src="../../design/example.png">`\n\n'
                '```html\n<img src="../../design/example.png">\n```\n'
                '![Remote](https://example.org/a.png)\n'
            )
            assets: set[str] = set()
            rendered = build.transform_markdown(text, "docs/en/README.md", "intro.md", {}, links, src, assets)
            self.assertIn('<img src="design/prime.png" alt="">', rendered)
            self.assertIn('![Mark](design/prime.png "Vinbero")', rendered)
            # Examples in code stay as they are, and need no file.
            self.assertIn('`<img src="../../design/example.png">`', rendered)
            self.assertIn('```html\n<img src="../../design/example.png">\n```', rendered)
            self.assertIn("![Remote](https://example.org/a.png)", rendered)
            self.assertEqual(assets, {"design/prime.png"})
            (root / "design/logo-w.png").write_bytes(b"png")
            text = (
                "<picture><source srcset='../../design/logo-w.png 2x, ../../design/prime.png' "
                'media="(prefers-color-scheme: dark)"><img src=\'../../design/prime.png?raw=true\'></picture>\n'
                "[![Logo](../../design/prime.png#mark)](https://example.org) and "
                '[![Logo](../../design/logo-w.png)](../../design/prime.png)\n'
                'The packet has src="2001:db8::1".\n'
            )
            assets = set()
            rendered = build.transform_markdown(text, "docs/en/README.md", "intro.md", {}, links, src, assets)
            self.assertIn("srcset='design/logo-w.png 2x, design/prime.png'", rendered)
            self.assertIn("src='design/prime.png?raw=true'", rendered)
            self.assertIn("[![Logo](design/prime.png#mark)](https://example.org)", rendered)
            self.assertIn(f"[![Logo](design/logo-w.png)]({build.REPO_URL}/blob/main/design/prime.png)", rendered)
            self.assertIn('The packet has src="2001:db8::1".', rendered)
            self.assertEqual(assets, {"design/prime.png", "design/logo-w.png"})
            (root / "design/traffic graph.png").write_bytes(b"png")
            text = (
                '<picture><source media="(width >= 600px)" srcset="../../design/logo-w.png?crop=1,2 2x">'
                '<img src="https://cdn.example.org/a.jpg?crop=12,24"></picture>\n'
                '[<img src="../../design/traffic%20graph.png" width="100">](https://example.org)\n'
            )
            assets = set()
            rendered = build.transform_markdown(text, "docs/en/README.md", "intro.md", {}, links, src, assets)
            self.assertIn('srcset="design/logo-w.png?crop=1,2 2x"', rendered)
            self.assertIn('[<img src="design/traffic%20graph.png" width="100">](https://example.org)', rendered)
            self.assertEqual(assets, {"design/logo-w.png", "design/traffic graph.png"})
            for missing in ('<img src="../../design/missing.png">', "![x](../../design/missing.png)"):
                with self.assertRaisesRegex(FileNotFoundError, "missing image"):
                    build.transform_markdown(missing, "docs/en/README.md", "intro.md", {}, links, src)

    def test_broken_image_in_a_built_page_fails_verification(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp) / "site"
            (site / "ja").mkdir(parents=True)
            (site / "ja/index.html").write_text('<img src="design/prime.png">')
            (site / "ja/design").mkdir()
            (site / "ja/design/prime.png").write_bytes(b"png")
            (site / "ja/design/traffic graph.png").write_bytes(b"png")
            (site / "ja/fine.html").write_text(
                '<img src="design/prime.png?raw=true#x"><img src="design/traffic%20graph.png">'
                '<img src="design/traffic graph.png">'
                '<source media="(width >= 600px)" srcset="design/prime.png 2x, '
                'https://cdn.example.org/a.jpg?crop=12,24 3x">')
            with mock.patch.object(build, "ROOT", Path(tmp)):
                build.normalize_and_verify_built_site(site, {"ja": ({}, set())})
                for page in (
                        '<source media="(width >= 600px)" srcset="design/missing.png 2x">','<p><img alt="" src="../design/prime.png"></p>',
                             "<picture><source srcset='design/prime.png 1x, design/dark.png 2x'></picture>"):
                    (site / "ja/page.html").write_text(page)
                    with self.assertRaisesRegex(SystemExit, "broken image"):
                        build.normalize_and_verify_built_site(site, {"ja": ({}, set())})

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_printing_waits_for_the_diagrams(self):
        script = "const mermaidScript = '../mermaid.min.js';\n" + (WEBSITE_DIR / "mermaid-init.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
function page(mermaid) {
    const events = [];
    let loader, observer;
    const classes = new Set(['light']);
    const window = {print: () => events.push('print'), mermaid: mermaid(events)};
    require('node:vm').runInNewContext(script, {
        window, URL, console: {error: () => events.push('error')},
        getComputedStyle: () => ({fontFamily: 'serif'}),
        MutationObserver: class { constructor(f) { observer = f; } observe() {} },
        document: {
            currentScript: {src: 'https://example.org/Vinbero/ja/mermaid-init.js?v=1'},
            querySelectorAll: () => [{textContent: 'graph LR', removeAttribute() {}}],
            documentElement: {classList: {contains: name => classes.has(name)}},
            body: {},
            head: {append: element => { loader = element; }},
            createElement: () => ({}),
        },
    });
    const theme = name => { classes.clear(); classes.add(name); observer(); };
    return {events, window, loader: () => loader, theme};
}
const drawing = events => ({
    initialize() {},
    run: async () => { await wait(20); events.push('drawn'); },
});
(async () => {
    // Printing starts before Mermaid has loaded and waits for the drawing.
    let p = page(drawing);
    assert.equal(p.loader().src, 'https://example.org/Vinbero/mermaid.min.js');
    p.window.print();
    await wait(5);
    assert.deepEqual(p.events, []);
    p.loader().onload();
    await wait(60);
    assert.deepEqual(p.events, ['drawn', 'print']);

    // A change of theme while printing waits is drawn before printing.
    p = page(drawing);
    p.loader().onload();
    p.window.print();
    await wait(5);
    p.theme('navy');
    await wait(80);
    assert.deepEqual(p.events, ['drawn', 'drawn', 'print']);

    // A failure is logged, and printing and later redraws still happen.
    let calls = 0;
    p = page(events => ({
        initialize() { if (calls++ === 0) throw new Error('bad config'); },
        run: async () => { events.push('drawn'); },
    }));
    p.loader().onload();
    p.window.print();
    await wait(20);
    p.theme('navy');
    await wait(20);
    assert.deepEqual(p.events, ['error', 'print', 'drawn']);

    // Without Mermaid, printing still happens.
    p = page(drawing);
    p.window.print();
    p.loader().onerror();
    await wait(5);
    assert.deepEqual(p.events, ['error', 'print']);
})().catch(error => { console.log(error); process.exit(1); });
"""], input=script, text=True, check=True)

    def test_vendored_mermaid_is_checked_against_its_checksum(self):
        path = build.vendored_mermaid()
        self.assertEqual(path.name, build.MERMAID)
        with tempfile.TemporaryDirectory() as tmp:
            vendor = Path(tmp) / "vendor"
            vendor.mkdir()
            (vendor / build.MERMAID).write_bytes(path.read_bytes() + b";")
            shutil.copy2(path.parent / "SHA256SUMS", vendor / "SHA256SUMS")
            with mock.patch.object(build, "WEBSITE_DIR", Path(tmp)), \
                    mock.patch.object(build, "ROOT", Path(tmp)):
                with self.assertRaisesRegex(ValueError, "does not match"):
                    build.vendored_mermaid()
                digest = hashlib.sha256((vendor / build.MERMAID).read_bytes()).hexdigest()
                (vendor / "SHA256SUMS").write_text(f"{digest}  {build.MERMAID}\n")
                self.assertEqual(build.vendored_mermaid(), vendor / build.MERMAID)

    def test_every_book_finds_the_one_copy_of_mermaid(self):
        from urllib.parse import urljoin
        site = "https://example.org/Vinbero/"
        for book, site_root_rel in (("ja/", ""), ("en/", ""), ("v1.2.3/ja/", "../")):
            script = urljoin(site + book, "mermaid-init.js?v=0123")
            self.assertEqual(urljoin(script, build.mermaid_src(site_root_rel)), site + build.MERMAID)

    def test_asset_urls_follow_content_in_nested_and_print_pages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            book = Path(tmp)
            (book / "cli").mkdir()
            (book / "figures/svg").mkdir(parents=True)
            for asset in build.VERSIONED_ASSETS:
                (book / asset).write_text(asset, encoding="utf-8")
            diagram = book / "figures/svg/path.svg"
            page = book / "cli/capture.html"
            printer = book / "print.html"
            urls = []
            for data in (b"first", b"second"):
                diagram.write_bytes(data)
                page.write_text(
                    '<link href="../custom.css"><script src="../toc.js"></script>'
                    '<a href="../figures/svg/path.svg"><img src="../figures/svg/path.svg"></a>'
                    '<a href="capture.html#figure">link</a><link href="../highlight.css">',
                    encoding="utf-8",
                )
                printer.write_text('<img src="cli/../figures/svg/path.svg">', encoding="utf-8")
                build.version_asset_urls(book, {"path.svg"})
                rendered = page.read_text(encoding="utf-8")
                self.assertIn('href="../custom.css?v=', rendered)
                self.assertIn('src="../toc.js?v=', rendered)
                self.assertIn('href="capture.html#figure"', rendered)
                self.assertIn('href="../highlight.css"', rendered)
                url = printer.read_text(encoding="utf-8").split('"')[1].removeprefix("cli/")
                self.assertIn("path.svg?v=", url)
                self.assertEqual(rendered.count(url), 2)
                urls.append(url)
            self.assertNotEqual(urls[0], urls[1])

    def test_figure_links_to_full_size_svg_from_nested_chapter(self) -> None:
        for lang, label in (("ja", "拡大"), ("en", "Enlarge")):
            with self.subTest(lang=lang):
                rendered = build.transform_markdown(
                    '![A & `B`](../../figures/svg/path.svg){#fig:path width=155mm}',
                    f"docs/{lang}/cli/capture.md",
                    "cli/capture.md",
                    {"path": ("1.1", "cli/capture.md")},
                    build.Links(lang=lang, own={}),
                    build.Source(root=ROOT, ref="main"),
                )
                self.assertIn('id="fig-path"', rendered)
                self.assertIn('href="../figures/svg/path.svg"', rendered)
                self.assertIn('src="../figures/svg/path.svg"', rendered)
                self.assertIn('alt="A &amp; `B`"', rendered)
                self.assertIn("A &amp; <code>B</code>", rendered)
                self.assertIn(label, rendered)
                self.assertNotIn("max-width", rendered)


class TestLanguageParity(unittest.TestCase):
    JA = """```mermaid
sequenceDiagram
    participant Op as オペレーター
    participant V as Vinbero
    Note over Op,V: Phase 1: SID 登録
    Op->>V: SidFunctionCreate (End.DT4)
    loop 毎秒
        V-->>Op: 応答
    end
    D--xQ: queue が満杯なら drop
```"""
    EN = """```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    Note over Op,V: Phase 1: register the SID
    Op->>V: SidFunctionCreate (End.DT4)
    loop every second
        V-->>Op: reply
    end
    D--xQ: drop and record the debt when the queue is full
```"""
    FLOW_JA = """```mermaid
flowchart LR
    Q{"RT が VRF の<br/>import RT に一致?"}
    MAPS[(BPF maps)]
    subgraph O1["RT4 が先"]
        A1["RT4 受信"] --> A2["membership に記録"]
    end
    Q -->|一致| INST["install"]
    Q -->|"未解決 / BUM"| B
    state "未登録" as Absent
```"""
    FLOW_EN = """```mermaid
flowchart LR
    Q{"RT matches an<br/>import RT of the VRF?"}
    MAPS[(BPF maps)]
    subgraph O1["RT4 first"]
        A1["RT4 received"] --> A2["recorded in membership"]
    end
    Q -->|match| INST["install"]
    Q -->|"unresolved / BUM"| B
    state "Not registered" as Absent
```"""

    def test_translated_mermaid_labels_keep_the_block_the_same(self):
        self.assertTrue(parity.same_block(self.JA, self.EN))
        self.assertTrue(parity.same_block(self.FLOW_JA, self.FLOW_EN))

    def test_mermaid_structure_changes_are_differences(self):
        changes = [
            (self.EN, "Op->>V: SidFunctionCreate", "Op-->>V: SidFunctionCreate"),
            (self.EN, "participant V as Vinbero", "participant W as Vinbero"),
            (self.EN, "    end\n", ""),
            (self.FLOW_EN, "A1[\"RT4 received\"] --> A2", "A1[\"RT4 received\"] --> A3"),
            (self.FLOW_EN, "MAPS[(BPF maps)]", "MAPS[BPF maps]"),
            (self.FLOW_EN, "subgraph O1", "subgraph O2"),
            (self.FLOW_EN, "as Absent", "as Missing"),
        ]
        for text, old, new in changes:
            with self.subTest(change=new):
                self.assertIn(old, text)
                ja = self.JA if text is self.EN else self.FLOW_JA
                self.assertFalse(parity.same_block(ja, text.replace(old, new, 1)))

    def test_other_code_blocks_keep_the_comment_rule(self):
        ja = "```sh\nvinbero sid list   # 一覧を表示\n```"
        self.assertTrue(parity.same_block(ja, "```sh\nvinbero sid list   # list the SIDs\n```"))
        self.assertFalse(parity.same_block(ja, "```sh\nvinbero sid get   # list the SIDs\n```"))
        ja = "```yaml\nmultiplier: 3    # 3 回失敗で down\n```"
        self.assertTrue(parity.same_block(ja, "```yaml\nmultiplier: 3    # down after three misses\n```"))
        self.assertFalse(parity.same_block(ja, "```yaml\nmultiplier: 30   # down after three misses\n```"))

    def test_mermaid_edge_text_and_classes(self):
        ja = ("```mermaid\nflowchart LR\n    leg1(( )):::leg --- pe1\n    pe1 <-. 転送 .-> p\n"
              "    A -- 文字 --> B\n    C --経路--> D --o E\n```")
        en = ("```mermaid\nflowchart LR\n    leg1(( )):::leg --- pe1\n    pe1 <-. Forwarding .-> p\n"
              "    A -- text --> B\n    C --path--> D --o E\n```")
        self.assertTrue(parity.same_block(ja, en))
        for old, new in (("--- pe1", "--> pe2"), ("<-. Forwarding .-> p", "<-. Forwarding .-> q"),
                         ("A -- text --> B", "A -- text --- B"), ("D --o E", "F --o E")):
            with self.subTest(change=new):
                self.assertFalse(parity.same_block(ja, en.replace(old, new)))
        chain = "```mermaid\nflowchart LR\n    A --- B --- C\n```"
        self.assertFalse(parity.same_block(chain, chain.replace("B", "D")))
        # A--oB is a circle arrow to B, not the start of an edge text.
        compact = "```mermaid\nflowchart LR\n    A--oB-->C\n```"
        self.assertFalse(parity.same_block(compact, compact.replace("--oB", "--xD")))
        # A dotted text may start with o or x.
        self.assertTrue(parity.same_block("```mermaid\nflowchart LR\n    A -.送信.-> B\n```",
                                          "```mermaid\nflowchart LR\n    A -.outbound.-> B\n```"))

    def test_report_lists_japanese_left_in_english_mermaid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs/ja").mkdir(parents=True)
            (root / "docs/en").mkdir(parents=True)
            (root / "docs/design/ja").mkdir(parents=True)
            (root / "docs/design/en").mkdir(parents=True)
            for lang, title in (("ja", "はじめに"), ("en", "Introduction")):
                (root / f"docs/{lang}/README.md").write_text(f"# {title}\n")
            (root / "docs/OUTLINE.md").write_text(
                "# Outline\n[はじめに](docs/ja/README.md)\n## Part 1: 設計\n- [A](docs/design/ja/a.md)\n")
            (root / "docs/OUTLINE.en.md").write_text(
                "# Outline\n[Introduction](docs/en/README.md)\n## Part 1: Design\n- [A](docs/design/en/a.md)\n")
            (root / "docs/design/ja/a.md").write_text(f"# A\n\n{self.JA}\n")
            (root / "docs/design/en/a.md").write_text(f"# A\n\n{self.JA}\n")
            ja, en = build.parse_outline(root, "ja"), build.parse_outline(root, "en")
            report = parity.compare(root, ja, en)
            self.assertTrue(any("Japanese text in en code blocks: #1" in line for line in report), report)
            (root / "docs/design/en/a.md").write_text(f"# A\n\n{self.EN}\n")
            self.assertEqual(parity.compare(root, ja, en), [])


class TestVersionHistory(unittest.TestCase):
    def test_tags_resolve_to_commits_in_release_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            git("init", "-q")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            git("commit", "--allow-empty", "-qm", "first")
            first = git("rev-parse", "HEAD")
            git("tag", "v0.9.0")
            git("commit", "--allow-empty", "-qm", "second")
            second = git("rev-parse", "HEAD")
            git("tag", "-a", "v0.10.0", "-m", "annotated release")
            git("tag", "v0.11.0-rc1")
            tags = build.history.releases(root)
            self.assertEqual(list(tags.items()), [("v0.10.0", second), ("v0.9.0", first)])

    def test_snapshot_reads_only_regular_approved_articles_at_requested_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            docs = root / "docs/ja"
            docs.mkdir(parents=True)
            guide = docs / "handtest.md"
            guide.write_text("first")
            (docs / "extra.md").write_text("unlisted")
            (docs / "alias.md").symlink_to("extra.md")
            build.history.git(root, "init", "-q")
            build.history.git(root, "add", "docs")
            build.history.git(root, "-c", "user.name=Test", "-c", "user.email=docs@example.org",
                              "commit", "-qm", "initial")
            guide.write_text("second")
            self.assertEqual(build.history.snapshot(root, "HEAD", {"docs/ja/handtest.md", "docs/ja/alias.md"}),
                             {"docs/ja/handtest.md": build.history.git(root, "rev-parse", "HEAD:docs/ja/handtest.md")})

    def test_a_commit_costs_one_entry_and_shares_its_catalogue(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            git("init", "-q", "-b", "main")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            for lang, name in (("ja", "OUTLINE.md"), ("en", "OUTLINE.en.md")):
                (root / f"docs/design/{lang}").mkdir(parents=True)
                (root / f"docs/{lang}").mkdir()
                (root / f"docs/{lang}/README.md").write_text(f"# Home {lang}\n")
                (root / f"docs/design/{lang}/a.md").write_text(f"# A {lang}\n")
                (root / "docs" / name).write_text(
                    f"# Outline\n[Home](docs/{lang}/README.md)\n## Part 1: Pages\n"
                    f"### Chapter\n- [A](docs/design/{lang}/a.md) | About A\n")
            git("add", "docs")
            git("commit", "-qm", "docs")
            first = git("rev-parse", "HEAD")
            git("commit", "--allow-empty", "-qm", "code only")
            second = git("rev-parse", "HEAD")
            (root / "docs/design/en/a.md").write_text("# A en\n\nChanged.\n")
            git("commit", "-qam", "change a page")
            head = git("rev-parse", "HEAD")
            (root / "docs/website").mkdir()
            (root / "docs/website/archive.js").write_text("")
            site = root / "site"
            site.mkdir()
            with mock.patch.object(build.history, "render_articles") as render, \
                    mock.patch.object(build.history, "reader_layout", return_value={}):
                legacy = build.history.build_archive(
                    root, site, root / "work", head, {"v0.1.0": first}, {"main"}, True,
                    lambda text, lang: text, lambda raw: [], "/Vinbero/")
            # No file per commit: the 404 page opens every permalink.
            self.assertFalse((site / "commit").exists())
            commits = json.loads((site / "commits.json").read_text())
            self.assertEqual(set(commits), {first, second, head})
            self.assertEqual(commits[first], commits[second])
            self.assertNotEqual(commits[first], commits[head])
            self.assertEqual(len(list((site / "history").glob("catalogue-*.json"))), 2)
            data = json.loads((site / f"history/catalogue-{commits[second]}.json").read_text())
            self.assertEqual(data["books"]["en"]["a.html"][1], "docs/design/en/a.md")
            self.assertEqual(legacy, [{"version": "v0.1.0", "label": "v0.1.0", "commit": first,
                                       "path": "v0.1.0/", "archive": True,
                                       "catalogue": commits[first], "languages": ["ja", "en"]}])
            page = (site / "404.html").read_text()
            self.assertRegex(page, r'<script defer src="/Vinbero/history/reader-\w+\.js" data-root="/Vinbero/">')
            self.assertIn('href="/Vinbero/ja/css/variables.css"', page)
            self.assertIn('name="robots" content="noindex"', page)
            # A chapter page has the heading and table of the books' chapter pages.
            articles = render.call_args.args[0].values()
            self.assertIn("# Chapter\n\n## In this chapter\n\n| Page | Summary |\n|---|---|\n"
                          "| [A](../docs/design/en/a.md) | About A |\n", articles)
            self.assertTrue(any("## この章の構成" in text for text in articles))

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_the_404_page_routes_permalinks_and_other_paths(self):
        script = (WEBSITE_DIR / "archive.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const sha = 'a'.repeat(40), twin = 'a'.repeat(39) + 'b', other = 'ab' + 'c'.repeat(38);
const site = 'https://example.org/Vinbero/';
const files = {
    'commits.json': {[sha]: 'k1', [twin]: 'k1', [other]: 'k2'},
    'versions.json': [{version: 'main'}, {version: 'v0.1.0', archive: true, commit: other, catalogue: 'k2'}],
    'history/catalogue-k1.json': {books: {ja: {'intro.html': ['Home', 'docs/ja/README.md', 'x'],
                                               'vrf.html': ['VRF', 'docs/design/ja/vrf.md', 'v']},
                                         en: {'intro.html': ['Home', 'docs/en/README.md', 'y']}}},
    'history/catalogue-k2.json': {books: {ja: {'intro.html': ['Home', 'docs/ja/README.md', 'x']}}},
    'history/ja.json': {styles: []}, 'history/en.json': {styles: []}, 'history/v.json': '<h1>VRF</h1>', 'history/x.json': '<h1>Home</h1>',
    'ja/404.html': 'ja 404', 'en/404.html': 'en 404',
};
// The events of opening href: redirects, documents written, and for a page
// that the reader shows, its title, language and the article it fetched.
// The fake DOM stops the reader when it starts to build the page.
async function open(href) {
    const events = [];
    const location = new URL(href);
    location.replace = url => events.push('replace ' + url);
    const history = {replaceState: (state, title, url) => events.push('url ' + url)};
    const document = {
        currentScript: {dataset: {root: '/Vinbero/'}},
        documentElement: {},
        open: () => {}, close: () => {},
        write: text => events.push('write ' + text),
        createElement: () => { throw new Error('page shown'); },
        getElementById: id => id === 'body-container' ? {} : null,
    };
    const fetch = async (url, options) => {
        const name = String(url).startsWith(site) ? String(url).slice(site.length) : null;
        if (/^history\/[a-z]\.json$/.test(name)) events.push('article ' + name);
        // Each deployment changes these: a cached copy would be stale.
        if (/^(commits|versions|history\/(ja|en))\.json$/.test(name) && options?.cache !== 'no-cache') {
            events.push('cached ' + name);
        }
        const body = files[name];
        return {ok: body !== undefined, json: async () => body, text: async () => body};
    };
    require('node:vm').runInNewContext(script, {
        document, location, history, fetch, URL,
        console: {error: (message, error) => { if (error.message !== 'page shown') events.push('error ' + error); }},
    });
    await wait(20);
    if (document.title) events.push(document.title + ' ' + document.documentElement.lang);
    return events;
}
(async () => {
    // A page of a full permalink or of an archived release opens.
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/vrf.html#h'),
                     ['article history/v.json', 'VRF · aaaaaaaaaaaa · Vinbero ja']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/'), ['article history/x.json', 'Home · aaaaaaaaaaaa · Vinbero ja']);
    // As on Pages, a name without .html finds the page, shown at its .html URL.
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/vrf?x=1#h'),
                     ['url ' + site + 'commit/' + sha + '/ja/vrf.html?x=1#h', 'article history/v.json',
                      'VRF · aaaaaaaaaaaa · Vinbero ja']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/index'),
                     ['url ' + site + 'commit/' + sha + '/ja/index.html', 'article history/x.json',
                      'Home · aaaaaaaaaaaa · Vinbero ja']);
    assert.deepEqual(await open(site + 'v0.1.0/ja/index.html'), ['article history/x.json', 'Home · v0.1.0 · Vinbero ja']);
    // A short hash moves to the full permalink and keeps the rest of the URL.
    assert.deepEqual(await open(site + 'commit/abccccc/ja/vrf.html?x=1#h'),
                     ['replace ' + site + 'commit/' + other + '/ja/vrf.html?x=1#h']);
    assert.deepEqual(await open(site + 'commit/%61bccccc/ja/vrf.html'),
                     ['replace ' + site + 'commit/' + other + '/ja/vrf.html']);
    assert.deepEqual(await open(site + '%63ommit/abccccc/ja/vrf%2Ehtml'),
                     ['replace ' + site + 'commit/' + other + '/ja/vrf%2Ehtml']);
    // An ambiguous, unknown or too short hash is not found.
    assert.deepEqual(await open(site + 'commit/aaaaaaa/ja/vrf.html'), ['write ja 404']);
    assert.deepEqual(await open(site + 'commit/' + 'f'.repeat(40) + '/en/vrf.html'), ['write en 404']);
    assert.deepEqual(await open(site + 'commit/abc/en/'), ['write en 404']);
    // The root of a version opens a book, English first.
    assert.deepEqual(await open(site + 'commit/' + sha + '/#top'), ['replace ' + site + 'commit/' + sha + '/en/#top']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/index.html'), ['replace ' + site + 'commit/' + sha + '/en/']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/index'), ['replace ' + site + 'commit/' + sha + '/en/']);
    // A release read from the archive is found through versions.json.
    assert.deepEqual(await open(site + 'v0.1.0/'), ['replace ' + site + 'v0.1.0/ja/']);
    assert.deepEqual(await open(site + 'v0.1.0/index'), ['replace ' + site + 'v0.1.0/ja/']);
    assert.deepEqual(await open(site + 'v0.2.0/ja/a.html'), ['write ja 404']);
    // A page or language that the revision lacks, and any other path.
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/missing.html'), ['write ja 404']);
    assert.deepEqual(await open(site + 'commit/' + other + '/en/'), ['write en 404']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/de/'), ['write ja 404']);
    assert.deepEqual(await open(site + 'en/missing.html'), ['write en 404']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/design/en/vrf.html'), ['write ja 404']);
    assert.deepEqual(await open(site + 'v0.1.0/ja/en/missing.html'), ['write ja 404']);
    assert.deepEqual(await open(site + 'v0.1.0/en/missing.html'), ['write en 404']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/en/%XX'), ['write en 404']);
    assert.deepEqual(await open('https://example.org/elsewhere/en/'), ['write ja 404']);
})().catch(error => { console.log(error); process.exit(1); });
"""], input=script, text=True, check=True)

    def test_local_server_serves_the_404_page_like_pages(self):
        import functools
        import serve
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer

        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp)
            (site / "404.html").write_text("not found page")
            (site / "ja").mkdir()
            (site / "ja/index.html").write_text("home")
            (site / "history").mkdir()
            handler = functools.partial(serve.PagesHandler, directory=tmp, prefix="/Vinbero/")
            with mock.patch.object(serve.PagesHandler, "log_message"), \
                    ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                threading.Thread(target=server.serve_forever, daemon=True).start()
                url = f"http://127.0.0.1:{server.server_address[1]}"

                def get(path):
                    try:
                        with urllib.request.urlopen(url + path) as response:
                            return response.status, response.read().decode()
                    except urllib.error.HTTPError as error:
                        with error:
                            return error.code, error.read().decode()

                self.assertEqual(get("/Vinbero/ja/"), (200, "home"))
                self.assertEqual(get("/Vinbero/ja/index.html?x=1"), (200, "home"))
                self.assertEqual(get("/Vinbero/commit/0123456/ja/a.html"), (404, "not found page"))
                self.assertEqual(get("/Vinbero/history/"), (404, "not found page"))
                self.assertEqual(get("/ja/"), (404, "not found page"))
                server.shutdown()

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")

    def test_figure_markers_in_examples_remain_literal(self):
        line = "![Example](../../figures/svg/test.svg){#fig:example}"
        result = build.archive_markdown(f"{line}\n```sh\n{line}\n```\n", "ja")
        self.assertEqual(result.count('<figure id="fig-example"'), 1)
        self.assertIn(f"```sh\n{line}\n```", result)

    def test_moved_chapter_cannot_overwrite_another_chapter(self):
        text = """# Book outline
[Home](docs/en/README.md)
## Part 1: Usage
### First
### Second <!-- page: part1-ch1 -->
"""
        with self.assertRaisesRegex(ValueError, "Duplicate chapter path.*part1-ch1"):
            build.history.parse_text(text, "en", lambda path: True)

    def test_permalinks_cover_the_first_parent_line_since_the_outline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            git("init", "-q", "-b", "main")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            git("commit", "--allow-empty", "-qm", "before the site")
            before = git("rev-parse", "HEAD")
            (root / "docs").mkdir()
            (root / "docs/OUTLINE.md").write_text("# Outline\n")
            git("add", "docs")
            git("commit", "-qm", "add the outline")
            outline = git("rev-parse", "HEAD")
            git("checkout", "-qb", "topic")
            git("commit", "--allow-empty", "-qm", "work on a branch")
            branch = git("rev-parse", "HEAD")
            git("checkout", "-q", "main")
            git("merge", "-q", "--no-ff", "-m", "merge the branch", "topic")
            merge = git("rev-parse", "HEAD")
            self.assertEqual(build.history.archived_revisions(root, merge, True), [merge, outline])
            self.assertNotIn(branch, build.history.archived_revisions(root, merge, True))
            self.assertNotIn(before, build.history.archived_revisions(root, merge, True))
            self.assertEqual(build.history.archived_revisions(root, merge, False), [merge])
            # A local build whose outline is not committed yet still has HEAD.
            self.assertEqual(build.history.archived_revisions(root, before, True), [before])

    def test_a_page_taken_out_of_the_outlines_keeps_its_permalinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            def outlines(*pages):
                for lang, name, intro in (("ja", "OUTLINE.md", "はじめに"), ("en", "OUTLINE.en.md", "Intro")):
                    entries = "".join(f"- [{p}](docs/design/{lang}/{p}.md)\n" for p in pages)
                    (root / "docs" / name).write_text(
                        f"# Outline\n[{intro}](docs/{lang}/README.md)\n## Part 1: Design\n{entries}")

            git("init", "-q", "-b", "main")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            (root / "docs").mkdir()
            outlines("vrf", "ecmp")
            git("add", "docs")
            git("commit", "-qm", "two pages")
            first = git("rev-parse", "HEAD")
            outlines("vrf")
            git("commit", "-qam", "drop ecmp")
            head = git("rev-parse", "HEAD")
            self.assertNotIn("docs/design/en/ecmp.md", build.history.public_pages(root)["en"])
            pages = build.history.public_pages(root, [head, first])
            self.assertEqual(list(pages["en"]), ["docs/en/README.md", "docs/design/en/vrf.md", "docs/design/en/ecmp.md"])
            self.assertEqual(pages["ja"]["docs/design/ja/ecmp.md"], "ecmp.html")

    def test_archived_outline_page_never_replaces_a_page_at_the_same_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            def git(*args):
                return build.history.git(root, *args)

            git("init", "-q", "-b", "main")
            git("config", "user.email", "docs@example.org")
            git("config", "user.name", "Docs test")
            for lang in ("ja", "en"):
                (root / f"docs/{lang}").mkdir(parents=True)
                (root / f"docs/{lang}/shot.jpg").write_bytes(b"jpg")
                (root / f"docs/{lang}/README.md").write_text(f"# Old {lang}\n")
                (root / f"docs/{lang}/home.md").write_text(f"# New {lang}\n")
                (root / f"docs/{lang}/a.md").write_text(f"# A {lang}\n")

            def outlines(intro):
                for lang, name in (("ja", "OUTLINE.md"), ("en", "OUTLINE.en.md")):
                    (root / "docs" / name).write_text(
                        f"# Outline\n[Home](docs/{lang}/{intro})\n## Part 1: Pages\n- [A](docs/{lang}/a.md)\n")

            outlines("README.md")
            git("add", "docs")
            git("commit", "-qm", "intro in README")
            outlines("home.md")
            git("commit", "-qam", "intro in home")
            head = git("rev-parse", "HEAD")
            (root / "docs/website").mkdir()
            (root / "docs/website/archive.js").write_text("")
            site, work = root / "site", root / "work"
            (site / "en").mkdir(parents=True)
            (site / "ja").mkdir()
            seen = {}

            def prepare(text, lang):
                seen.setdefault(lang, []).append(text)
                return text

            with mock.patch.object(build.history, "render_articles"), \
                    mock.patch.object(build.history, "reader_layout", return_value={}):
                build.history.build_archive(root, site, work, head, {}, {"main"}, True, prepare, lambda raw: [])
            json = __import__("json")
            key = json.loads((site / "commits.json").read_text())[head]
            data = json.loads((site / f"history/catalogue-{key}.json").read_text())
            self.assertEqual(data["books"]["en"]["intro.html"][1], "docs/en/home.md")
            # Every image type the books copy is in the archive too.
            self.assertIn("shot.jpg", data["diagrams"])
            self.assertTrue((site / "history" / data["diagrams"]["shot.jpg"]).is_file())

    def test_pull_requests_build_head_only(self):
        # "" is false in a GitHub expression: `cond && '' || x` always gives x.
        workflow = (ROOT / ".github/workflows/pages.yml").read_text()
        self.assertIn("SITE_BUILD_FLAGS: ${{ github.event_name != 'pull_request' && '--all-versions' || '' }}",
                      workflow)
        # Pull requests and main run the same, single build step, and it
        # fails on a parity difference.
        self.assertEqual(workflow.count("docs/website/build.py"), 1)
        self.assertIn("run: python3 docs/website/build.py --strict $SITE_BUILD_FLAGS", workflow)

    def test_public_pages_follow_the_source_of_the_language(self):
        paths = build.history.public_pages(ROOT)
        self.assertEqual(paths["ja"]["docs/ja/README.md"], "intro.html")
        self.assertEqual(paths["en"]["docs/en/README.md"], "intro.html")
        self.assertEqual(paths["ja"]["docs/design/ja/vrf.md"], paths["en"]["docs/design/en/vrf.md"])
        self.assertEqual(paths["ja"]["examples/end/README.ja.md"], "examples/end.html")


if __name__ == "__main__":
    unittest.main()
