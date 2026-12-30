#!/usr/bin/env python3
"""Unit tests for the documentation site builder in docs/website/."""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
WEBSITE_DIR = ROOT / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import build  # noqa: E402
import parity  # noqa: E402
import sitepages  # noqa: E402
from outline import derive_staged_path, parse_outline, parse_text  # noqa: E402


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

    def test_pin_maps_examples_use_the_enabled_field(self):
        # settings.pin_maps is a mapping, even when only enabled is set.
        scalar = re.compile(r"\bpin_maps:\s*(?:true|false)\b")
        bad = [page.repo_path for lang in ("ja", "en")
               for page in build.parse_outline(ROOT, lang).pages()
               if scalar.search((ROOT / page.repo_path).read_text(encoding="utf-8"))]
        self.assertEqual(bad, [])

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
        rendered = build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src)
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
        rendered = build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src)
        self.assertIn("```mermaid\ngraph LR\n    A --> B\n", rendered)
        self.assertNotIn("<pre", rendered)
        # A diagram in a list item stays in the item.
        text = "- Item\n\n  ~~~mermaid\n  graph LR\n    A --> B\n  ~~~\n"
        rendered = build.transform_markdown(text, "docs/design/en/x.md", "x.md", {}, links, src)
        self.assertIn('  <pre class="mermaid">\n  graph LR\n    A --&gt; B\n  </pre>', rendered)

    def test_design_drawings_match_across_languages(self):
        # Markdown parity checks fences. Compare the actual drawings too,
        # allowing translated labels but keeping the example and its geometry.
        drawings = {
            "packet-lookup": "forwarding_model",
            "vpn-route": "srv6_bgp",
            "shared-segment": "srv6_bgp",
            "plugin-slot": "cplane-plugin",
        }
        translations = {
            "miss": "該当なし", "1 path": "経路 1 本", "Outer IPv6 destination": "外側の IPv6 宛先",
            "BPF map writes in order": "BPF map への書き込み順",
            "Remote PE · 1 BUM frame": "遠端の PE · BUM フレーム 1 個",
            "DF · forward": "DF · 転送", "suppress": "転送しない", "CE · 1 copy": "CE · 1 個受信",
            "Destination": "宛先", "Return via": "終了時に呼ぶ関数",
        }
        for name, page in drawings.items():
            with self.subTest(drawing=name):
                en, labels = self.drawing("en", page, name)
                ja, translated = self.drawing("ja", page, name)
                self.assertEqual(en, ja)
                self.assertEqual([translations.get(t, t) for t in labels], translated)

    def drawing(self, lang, page, name):
        folder = ROOT / "docs/design" / lang
        source = (folder / (page + ".md")).read_text()
        image = re.search(r"!\[([^\]]+)\]\(" + re.escape(name + ".svg") + r"\)", source)
        self.assertIsNotNone(image)
        data = (folder / (name + ".svg")).read_text()
        self.assertNotRegex(data, r"@import|url\(|\bhref\s*=|<script\b")
        root = ET.fromstring(data)
        self.assertIn("viewBox", root.attrib)
        for label in (image[1], root.findtext("{*}title"), root.findtext("{*}desc")):
            self.assertTrue(label and label.strip())
            self.assertEqual(bool(parity.JAPANESE_RE.search(label)), lang == "ja")
        self.assertTrue((root.findtext("{*}style") or "").strip())
        localized = {"title", "desc", "text"}
        geometry = [(e.tag, e.attrib, None if e.tag.split("}")[-1] in localized else e.text)
                    for e in root.iter()]
        labels = [e.text for e in root.iterfind(".//{*}text")]
        if lang == "en":
            self.assertNotRegex(" ".join(labels), parity.JAPANESE_RE)
        return geometry, labels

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
    def test_forwarding_labs(self):
        script = (WEBSITE_DIR / "lab-models.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", script + """
const assert = require('node:assert/strict');
const {lookup, send, flowHash, pick, encapsulate, container} = VinberoLabs;
assert.equal(lookup('blue', '10.2.0.10', true).best, 1);
assert.equal(lookup('blue', '10.2.0.10', false).best, 0);
assert.equal(lookup('green', '10.2.0.10', true).best, 2);
assert.equal(lookup('green', '10.9.0.10', true).best, -1);
assert.equal(lookup('global', '10.9.0.10', true).best, 3);
assert.equal(lookup('green', '10.256.1.1', true), null);
const tables = {100: [{}, {}, {}], 200: [{}, {}, {}]};
assert.deepEqual(send(tables, 100, 0, 1).peers, [1, 2]);
assert.deepEqual(send(tables, 100, 1, 0).peers, [0]);
assert.deepEqual(send(tables, 100, 0, 1).peers, [1]);
assert.equal(tables[100][2][1], undefined);
assert.deepEqual(send(tables, 100, 0, '*').peers, [1, 2]);
assert.deepEqual(send(tables, 200, 0, 1).peers, [1, 2]);
// Little-endian ecmp_jhash_3words for the example UDP flow.
assert.equal(flowHash(49152), 4263131136);
const hash = flowHash(49153);
assert.equal(hash, 3259526458);
const paths = ['A', 'B', 'C'].map((name, i) => ({name, weight: i ? 1 : 2, up: true}));
assert.equal(pick(paths, hash, false).selected, 'B');
paths[1].up = false;
assert.equal(pick(paths, hash, false).selected, 'A');
paths[0].primary = true;
assert.equal(pick(paths, hash, false).total, 2);
paths[0].up = false;
assert.equal(pick(paths, hash, false).selected, 'C');
paths[2].up = false;
assert.equal(pick(paths, hash, false).selected, 'B');
assert.equal(pick(paths, hash, true).selected, undefined);
assert.equal(encapsulate(2, false, 1430, 1500).bytes, 1510);
assert.equal(encapsulate(2, true, 1430, 1500).bytes, 1494);
assert.equal(encapsulate(1, true, 1460, 1500).srh, 0);
assert.equal(encapsulate(1, true, 1460, 1500).limit, 1460);
for (const hops of [1, 2, 3]) {
    assert.equal(container(hops, hops - 1).address, 'fd00:aaaa:b002:b003:d004::');
    assert.equal(container(hops, hops).address, 'fd00:aaaa:b003:d004::');
    assert.equal(container(hops, hops).terminal, true);
}
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_plugin_counter_replacement(self):
        script = (WEBSITE_DIR / "lab-models.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", script + """
const assert = require('node:assert/strict');
const {counter} = VinberoLabs;
for (const count of [1, 3, 5]) {
    for (const increment of [0, 1, 10]) {
        const before = (increment || 1) * count;
        const after = (increment === 10 ? 4 : 1) * count;
        const phases = Array.from({length: 8}, (_, s) => counter(s, increment, count));
        assert.deepEqual(phases.map(p => p.total), [null, 0, 0, before, 0, after, after, null]);
        assert.deepEqual(phases.map(p => p.packets), [0, 0, 0, 1, 1, 2, 2, 2].map(n => n * count));
        assert.deepEqual(phases.map(p => p.bound), [false, false, true, true, true, true, false, false]);
    }
}
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_plugin_status(self):
        script = (WEBSITE_DIR / "lab-models.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", script + """
const assert = require('node:assert/strict');
const {pluginRows} = VinberoLabs;
const base = {name: 'edge', dead: false, input_ready: false, input_fault: '', cleanup_pending: false};
const sample = plugins => ({plugins, unrestored: []});
const replay = {...base, input: {version: 1}};
const lost = {...replay, input_fault: 'input: max_paths exceeded'};
const pending = {...lost, cleanup_pending: true};
const response = sample([base, replay, {...replay, input_ready: true},
    lost, pending, {...pending, dead: true}]);
response.unrestored.push({name: 'other', reason: 'missing locator'});
assert.deepEqual(pluginRows(response).map(row => row.state),
    ['running', 'replaying', 'running', 'input-incomplete', 'cleanup-pending', 'stopped', 'unrestored']);
assert.deepEqual(pluginRows(sample([])), []);
for (const malformed of [null, [], [base], {}, {plugins: []}, sample([null]), sample([{name:'edge'}]),
        sample([{...base, dead: 'false'}]), sample([{...base, input: []}]),
        {plugins: [], unrestored: [{name: 'other'}]}]) {
    assert.equal(pluginRows(malformed), null);
}
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_plugin_source_policy(self):
        script = (WEBSITE_DIR / "lab-models.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", script + """
const assert = require('node:assert/strict');
const {prefixes, sourcePolicy} = VinberoLabs;
for (const route of [true, false]) {
    for (const [index, prefix] of prefixes.entries()) {
        const {aux, allowed, reply} = sourcePolicy(index, route);
        const reject = prefix === 'fd00:100::bad/128';
        assert.equal(allowed, !reject);
        assert.equal(reply, !reject && route);
        const len = prefix.endsWith('/64') ? '40' : '80';
        const addr = 'fd00010000000000000000000000' + (reject ? '0bad' : '0000');
        assert.equal(Buffer.from(aux).toString('hex'),
            '0100000000000000' + len + '00000000000000' + addr);
    }
}
"""], check=True)

    def test_quick_start_builds_the_counter_and_removes_its_sid_first(self):
        for lang in ("ja", "en"):
            with self.subTest(lang=lang):
                text = (ROOT / f"docs/design/{lang}/getting_started.md").read_text(encoding="utf-8")
                blocks = re.findall(r"```bash\n(.+?)\n```", text, re.DOTALL)
                validate = next(b for b in blocks if "vinbero plugin validate" in b)
                install = next(b for b in blocks if "vinbero plugin register" in b)
                remove = next(b for b in blocks if "vinbero plugin unregister" in b)
                for block in (validate, install, remove):
                    subprocess.run(["bash", "-n"], input=block, text=True, check=True)
                self.assertIn("make -C sdk/examples/plugin-counter ", validate)
                for block in (validate, install):
                    self.assertIn("--prog sdk/examples/plugin-counter/plugin.o --program plugin_counter", block)
                self.assertIn("--action 32", install)
                self.assertIn("sid create --trigger-prefix fc00:2::32/128", install)
                self.assertRegex(remove, r"sid delete --trigger-prefix fc00:2::32/128 &&\s+"
                                         r"vinbero plugin unregister --type endpoint --index 32")

    def test_plugin_build_examples(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        for lang in ("ja", "en"):
            text = (ROOT / f"docs/design/{lang}/plugin_examples.md").read_text(encoding="utf-8")
            blocks = re.findall(r"```sh\n(.+?)\n```", text, re.DOTALL)
            self.assertEqual(len(blocks), text.count('<details class="recipe"'))
            self.assertGreater(len(blocks), 0)
            for block in blocks:
                self.assertNotIn("sudo ", block)
                self.assertNotIn("plugin register", block)
                if "plugin validate" in block:
                    directory = re.search(r"make -C (\S+)", block).group(1)
                    self.assertTrue((ROOT / directory / "plugin.c").is_file())
                    name = Path(directory).name.replace("-", "_")
                    self.assertIn(f"--prog {directory}/plugin.o --program {name}", block)
                    self.assertIn("plugin validate --type ", block)
                else:
                    for target in re.findall(r"^make (\S+)$", block, re.MULTILINE):
                        self.assertTrue(target.startswith("cplane-"))
                        self.assertIn(f"\n{target}:", makefile)
                    self.assertIn("test -s ", block)

    def test_searcher_handles_paste_and_empty_results(self):
        original = """searchbar.addEventListener('keyup', function(e) { searchbarKeyUpHandler(); }, false);
function globalKeyHandler(e) {
if (hasFocus() && e.keyCode === DOWN_KEYCODE) {}
}
showResults(false);
function formatSearchMetric(count, searchterm) {}
"""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "searcher.js"
            path.write_text(original, encoding="utf-8")
            build.adapt_searcher(path)
            js = path.read_text(encoding="utf-8")
            self.assertIn("addEventListener('input'", js)
            self.assertIn("addEventListener('compositionend'", js)
            self.assertIn("if (e.isComposing", js)
            self.assertIn("&& searchresults.firstElementChild &&", js)
            self.assertIn('current_searchterm = ""', js)
            with self.assertRaisesRegex(ValueError, "mdBook version"):
                build.adapt_searcher(path)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_reader_japanese_search_and_hop_navigation(self):
        script = (WEBSITE_DIR / "reader.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const listeners = {};
const diagram = {addEventListener(key, fn) { listeners[key] = fn; }};
const translation = {};
const radio = {name: 'hop'};
const label = {id: 'router2', parentElement: diagram, querySelector() { return radio; }};
radio.parentElement = label;
const location = {hash: '#router2'};
const history = {replaceState(state, title, hash) { location.hash = hash; }};
const document = {
    documentElement: {lang: 'ja'},
    getElementById(id) {
        if (id === label.id) return label;
        return id.startsWith('search') ? {setAttribute() {}} : null;
    },
    querySelector(s) { return s === '.walk' ? diagram : translation; }
};
class Index {
    search(query, options) { return [query, options]; }
}
const window = {elasticlunr: {Index}, addEventListener(key, fn) { listeners[key] = fn; }};
""" + script + """
const book = new Index();
book.documentStore = {docs: {
    1: {title: '例', body: 'IPv4 パケットの流れ'},
    2: {title: 'パケットの流れを追う', body: 'IPv4'},
    3: {title: 'パケットの流れ', body: 'IPv6'}
}};
assert.deepEqual(book.search('パケットの流れ ipv4').map(r => r.ref), ['2', '1']);
assert.deepEqual(book.search('転送'), []);
assert.deepEqual(book.search('IPv4', {expand: true}), ['IPv4', {expand: true}]);
const handled = [];
for (const key of ['ArrowLeft', 'ArrowRight', 'Tab']) {
    listeners.keydown({key, stopPropagation() { handled.push(key); }});
}
assert.deepEqual(handled, ['ArrowLeft', 'ArrowRight']);
assert.equal(radio.checked, true);
assert.equal(translation.hash, 'router2');
label.id = 'router3';
listeners.change({target: radio});
assert.equal(location.hash, '#router3');
assert.equal(translation.hash, 'router3');
location.hash = '#another-section';
listeners.hashchange();
assert.equal(translation.hash, '');
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_reader_restores_sidebar_when_resizing(self):
        script = (WEBSITE_DIR / "reader.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
function element() {
    return {
        setAttribute(k, v) { this[k] = String(v); },
        addEventListener(k, f) { this[k] = f; },
    };
}
const nav = element(), button = element(), checkbox = element(), media = element();
const window = {};
const document = {
    documentElement: {lang: 'en'},
    getElementById(id) {
        return {sidebar: nav, 'sidebar-toggle': button, 'sidebar-toggle-anchor': checkbox}[id];
    },
    querySelector() { return null; }
};
const localStorage = {setItem(key, value) { this[key] = value; }};
const matchMedia = () => media;
checkbox.checked = media.matches = true;
button.click = () => {
    checkbox.checked = !checkbox.checked;
    localStorage.setItem('mdbook-sidebar', checkbox.checked ? 'visible' : 'hidden');
    checkbox.change();
};
""" + script + """
function resize(wide) {
    media.matches = wide;
    media.change();
}
function key(key) { button.keydown({key, preventDefault() {}}); }
resize(false);
assert.equal(nav.inert, true);
assert.equal(button['aria-expanded'], 'false');
assert.equal(localStorage['mdbook-sidebar'], 'visible');
resize(true);
assert.equal(nav.inert, false);
key('Enter');
assert.equal(checkbox.checked, false);
resize(false);
key(' ');
assert.equal(checkbox.checked, true);
assert.equal(nav['aria-hidden'], 'false');
assert.equal(localStorage['mdbook-sidebar'], 'hidden');
resize(true);
assert.equal(checkbox.checked, false);
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_reader_theme_switch_after_another_tab_changed_the_preference(self):
        script = (WEBSITE_DIR / "reader.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const window = {};
const options = ['light', 'navy', 'coal'].map(id => ({id}));
const menu = {
    addEventListener(key, fn) { this[key] = fn; },
    querySelectorAll() { return options; }
};
const classes = new Set(['js', 'light', 'sidebar-visible', 'navy']);
const document = {
    documentElement: {lang: 'en', classList: {remove: name => classes.delete(name)}},
    getElementById(id) { return id === 'theme-list' ? menu : null; },
    querySelector() { return null; }
};
""" + script + """
menu.click({target: {closest() { return options[1]; }}});
assert.deepEqual([...classes], ['js', 'sidebar-visible', 'navy']);
"""], check=True)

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
                return build.git(root, *args)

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
            tags = build.releases(root)
            self.assertEqual(list(tags.items()), [("v0.10.0", second), ("v0.9.0", first)])

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_the_404_page_sends_old_permalinks_to_github(self):
        script = (WEBSITE_DIR / "not-found.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
const sha = 'a'.repeat(40);
const site = 'https://example.org/Vinbero/';
const repo = 'https://github.com/takehaya/Vinbero/';
const siteData = {root: '/Vinbero/', releases: ['v0.1.0'], sources: {
    ja: {'intro.html': 'docs/ja/README.md', 'vrf.html': 'docs/design/ja/vrf.md'},
    en: {'intro.html': 'docs/en/README.md', 'examples/end.html': 'examples/end/README.md'},
}};
const files = {'ja/404.html': 'ja 404', 'en/404.html': 'en 404'};
// What opening href does: the URL it moves to, or the 404 page it writes.
async function open(href) {
    const events = [];
    const location = new URL(href);
    location.replace = url => events.push('replace ' + url);
    const document = {
        open: () => {}, close: () => {},
        write: text => events.push('write ' + text),
    };
    const fetch = async url => {
        const name = String(url).startsWith(site) ? String(url).slice(site.length) : null;
        const body = files[name];
        return {ok: body !== undefined, text: async () => body};
    };
    require('node:vm').runInNewContext(script, {siteData, document, location, fetch, URL, console});
    await wait(10);
    return events;
}
(async () => {
    // A page of an old permalink opens its source file at the commit, with the fragment.
    assert.deepEqual(await open(site + 'commit/' + sha + '/ja/vrf.html?x=1#h'),
                     ['replace ' + repo + 'blob/' + sha + '/docs/design/ja/vrf.md#h']);
    assert.deepEqual(await open(site + 'commit/' + sha + '/en/examples/end.html'),
                     ['replace ' + repo + 'blob/' + sha + '/examples/end/README.md']);
    // A short or uppercase hash, a name without .html, escapes and the book root.
    assert.deepEqual(await open(site + 'commit/ABCDEF0/ja/vrf'), ['replace ' + repo + 'blob/abcdef0/docs/design/ja/vrf.md']);
    assert.deepEqual(await open(site + '%63ommit/abcdef0/ja/vrf%2Ehtml'), ['replace ' + repo + 'blob/abcdef0/docs/design/ja/vrf.md']);
    for (const root of ['', 'index.html', 'index']) {
        assert.deepEqual(await open(site + 'commit/' + sha + '/en/' + root), ['replace ' + repo + 'blob/' + sha + '/docs/en/README.md']);
    }
    // A page without a source file, a version root or an unknown language: the tree.
    for (const rest of ['/ja/print.html', '/ja/part2-ch1.html', '/ja/missing.html', '/en/vrf.html', '/', '', '/de/x.html']) {
        assert.deepEqual(await open(site + 'commit/' + sha + rest), ['replace ' + repo + 'tree/' + sha]);
    }
    // A release that is no longer a book moves to its tag; an unknown one is not found.
    assert.deepEqual(await open(site + 'v0.1.0/ja/vrf.html'), ['replace ' + repo + 'tree/v0.1.0']);
    assert.deepEqual(await open(site + 'v0.1.0'), ['replace ' + repo + 'tree/v0.1.0']);
    assert.deepEqual(await open(site + 'v0.2.0/en/vrf.html'), ['write en 404']);
    // Any other path gets the books' 404 page in the language the path names.
    assert.deepEqual(await open(site + 'commit/abc/en/'), ['write ja 404']);
    assert.deepEqual(await open(site + 'en/missing.html'), ['write en 404']);
    assert.deepEqual(await open(site + 'ja/en/missing.html'), ['write ja 404']);
    assert.deepEqual(await open(site + 'en/%XX'), ['write en 404']);
    assert.deepEqual(await open(site + 'history/catalogue-1.json'), ['write ja 404']);
    assert.deepEqual(await open('https://example.org/elsewhere/en/'), ['write ja 404']);
})().catch(error => { console.log(error); process.exit(1); });
"""], input=script, text=True, check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_heading_ids_follow_github(self):
        script = (WEBSITE_DIR / "version-switcher.js").read_text()
        subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const context = {docsBook: {}, document: {querySelector: () => null}};
require('node:vm').runInNewContext(require('node:fs').readFileSync(0, 'utf8'), context);
const slugs = texts => { const seen = new Map(); return texts.map(text => context.githubSlug(text, seen)); };
// Headings of docs/design/ja/vrf.md and the ids GitHub gives them.
assert.deepEqual(slugs(['VRF オブジェクト設計', 'Identity と vrf_id', '概要（Overview）', 'global VRF の direct lookup (fib_lookup_global)']),
                 ['vrf-オブジェクト設計', 'identity-と-vrf_id', '概要overview', 'global-vrf-の-direct-lookup-fib_lookup_global']);
// Where GitHub and mdBook differ: letters outside A-Z are lowercased, a
// number that is not a decimal digit is dropped (bridge_domain.md has ①),
// and only ' ' becomes '-'.
assert.deepEqual(slugs(['Ärger', '① HeadendL2Create で', 'x² ½', 'a\u3000b', 'H.Encaps.Red / End.DT2']),
                 ['ärger', '-headendl2create-で', 'x-', 'ab', 'hencapsred--enddt2']);
assert.deepEqual(slugs(['a\tb']), ['ab']);
// Repeated ids are numbered, also past an id that the text already gave.
assert.deepEqual(slugs(['Overview', 'Overview', 'Overview-1', 'Overview']), ['overview', 'overview-1', 'overview-1-1', 'overview-2']);
"""], input=script, text=True, check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_the_version_selector_and_copy_permalink_link_to_github(self):
        script = (WEBSITE_DIR / "version-switcher.js").read_text()
        result = subprocess.run(["node", "-e", r"""
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
const head = 'c'.repeat(40), release = 'abcdef1' + '2'.repeat(33);
const repo = 'https://github.com/takehaya/Vinbero/';
const site = 'https://example.org/Vinbero/';
const rows = [{version: 'main', commit: head, path: '', languages: ['ja', 'en']},
              {version: 'v0.1.0', commit: release, path: 'v0.1.0/', languages: ['ja', 'en']}];
const book = {
    commit: head, lang: 'en', languages: ['ja', 'en'],
    pages: {'intro.html': 'intro.html', 'examples/end.html': 'examples/end.html', 'part1-ch1.html': 'part1-ch1.html'},
    sources: {'intro.html': 'docs/en/README.md', 'examples/end.html': 'examples/end/README.md'},
};
// The menu bar of a book page at href, with a fake DOM that is just enough
// for the switcher: the page has three headings and, after the second, an
// element with the id "figure".
function page(href, {version = 'main', siteRoot = '', pathToRoot = '', failVersions = 0, hold = '', failPages = false} = {}) {
    const location = new URL(href);
    // hold names the file whose fetch waits for release().
    let release = () => {}, fetches = 0;
    const gate = new Promise(resolve => { release = resolve; });
    const events = [];
    location.assign = url => events.push('assign ' + url);
    const created = [];
    const element = tag => {
        const children = {};
        const listeners = [];
        const el = {
            tag, dataset: {}, setAttribute() {}, append() {}, prepend() {}, before() {}, replaceChildren() {},
            addEventListener: (type, listener) => listeners.push([type, listener]),
            showModal() { el.open = true; events.push('dialog shown'); },
            close() {
                el.open = false;
                // A browser queues the close event.
                setTimeout(() => { for (const [type, listener] of listeners) if (type === 'close') listener(); }, 0);
            },
            focus() {},
            select() {}, querySelector: selector => children[selector] ||= element(selector),
            cloneNode: () => element(tag),
        };
        created.push(el);
        return el;
    };
    const headings = ['End example', 'Quick start', 'Quick start'].map((textContent, order) =>
        ({textContent, order, id: ['end-example', 'quick-start', 'quick-start-1'][order]}));
    const nodes = [...headings, {id: 'figure', order: 1.5}];
    for (const node of nodes) {
        node.compareDocumentPosition = other => other.order > node.order ? 4 : other.order < node.order ? 2 : 0;
    }
    const main = {contains: () => true, querySelectorAll: () => headings, before() {}};
    const document = {
        baseURI: location.href,
        body: element('body'),
        createElement: element,
        getElementById: id => nodes.find(node => node.id === id) || null,
        querySelector: selector => selector === 'main' ? main : selector === '#menu-bar .right-buttons' ? element('menu') : null,
    };
    const fetch = async url => {
        const name = String(url).slice(site.length);
        if (name === 'versions.json') fetches++;
        if (name === hold || (hold === 'pages.json' && name.endsWith('pages.json'))) await gate;
        if (name === 'versions.json' && failVersions-- > 0) return {ok: false};
        if (name.endsWith('pages.json') && failPages) return {ok: false};
        const body = name === 'versions.json' ? rows :
            name.endsWith('pages.json') ? {pages: [{en: 'en/examples/end.html', ja: 'ja/examples/end.html'}]} : undefined;
        return {ok: body !== undefined, json: async () => body};
    };
    const navigator = {clipboard: {writeText: async text => events.push('copy ' + text)}};
    require('node:vm').runInNewContext(
        'const docsBook = ' + JSON.stringify({...book, version, siteRoot}) + ';\n' + script,
        {document, location, fetch, navigator, URL, Node: {DOCUMENT_POSITION_FOLLOWING: 4}, path_to_root: pathToRoot});
    const find = className => created.find(el => el.className === className);
    const dialog = find('versions-dialog');
    // Let the first fetch of versions.json settle, as it would before a reader acts.
    const settle = () => new Promise(resolve => setTimeout(resolve, 0));
    return {
        events, dialog, release, fetches: () => fetches, settle,
        openSelector: () => find('version-select').onclick(),
        // The newest button of the list for a version.
        row: version => created.findLast(el => el.dataset.version === version),
        lang: created.find(el => el.hreflang)?.href,
        copy: async () => { await settle(); await find('copy-permalink').onclick(); return events.at(-1); },
        submit: ref => {
            dialog.querySelector('input').value = ref;
            dialog.open = true;
            return dialog.querySelector('form').onsubmit({preventDefault() {}});
        },
        async open(ref) {
            await settle();
            await this.submit(ref);
            return events.at(-1);
        },
    };
}
(async () => {
    // Copy permalink on main: the source file at the deployed commit and
    // GitHub's id for the heading, also for a name without .html, an escaped
    // name, and an element under a heading.
    const end = site + 'en/examples/end';
    assert.equal(await page(end + '#quick-start-1', {pathToRoot: '../'}).copy(),
                 'copy ' + repo + 'blob/' + head + '/examples/end/README.md#quick-start-1');
    assert.equal(await page(site + 'en/examples/%65nd.html#figure', {pathToRoot: '../'}).copy(),
                 'copy ' + repo + 'blob/' + head + '/examples/end/README.md#quick-start');
    assert.equal(await page(site + 'en/examples/end.html', {pathToRoot: '../'}).copy(),
                 'copy ' + repo + 'blob/' + head + '/examples/end/README.md');
    for (const root of ['', 'index.html', 'index']) {
        assert.equal(await page(site + 'en/' + root).copy(), 'copy ' + repo + 'blob/' + head + '/docs/en/README.md');
    }
    assert.equal(await page(site + 'en/part1-ch1.html#end-example').copy(), 'copy ' + repo + 'tree/' + head);
    // A release book keeps its own URL.
    assert.equal(await page(site + 'v0.1.0/en/examples/end.html#quick-start', {version: 'v0.1.0', siteRoot: '../', pathToRoot: '../'}).copy(),
                 'copy ' + site + 'v0.1.0/en/examples/end.html#quick-start');
    // A typed hash or an unlisted tag opens the page's source on GitHub; the
    // tag or the hash of a listed version opens its book.
    assert.equal(await page(end + '#quick-start', {pathToRoot: '../'}).open(' ABCDEF0 '),
                 'assign ' + repo + 'blob/abcdef0/examples/end/README.md#quick-start');
    assert.equal(await page(end, {pathToRoot: '../'}).open('v0.0.9'), 'assign ' + repo + 'blob/v0.0.9/examples/end/README.md');
    assert.equal(await page(site + 'en/part1-ch1.html').open('abcdef0'), 'assign ' + repo + 'tree/abcdef0');
    assert.equal(await page(end + '#quick-start', {pathToRoot: '../'}).open('abcdef1'),
                 'assign ' + site + 'v0.1.0/en/examples/end.html#quick-start');
    assert.equal(await page(end, {pathToRoot: '../'}).open('v0.1.0'), 'assign ' + site + 'v0.1.0/en/examples/end.html');
    // Without versions.json nothing opens (the first fetch and the one the
    // submit starts fail); the next try fetches it again.
    const flaky = page(end, {pathToRoot: '../', failVersions: 2});
    assert.equal(await flaky.open('v0.1.0'), undefined);
    assert.equal(await flaky.open('v0.1.0'), 'assign ' + site + 'v0.1.0/en/examples/end.html');
    // Typing does not fetch versions.json again after a failure.
    const typing = page(end, {pathToRoot: '../', failVersions: 9});
    await new Promise(resolve => setTimeout(resolve, 0));
    for (const ref of ['a', 'ab', 'abc']) {
        typing.dialog.querySelector('input').value = ref;
        await typing.dialog.querySelector('input').oninput();
    }
    assert.equal(typing.fetches(), 1);
    // Opening the selector after a failure fetches versions.json again.
    const reopened = page(end, {pathToRoot: '../', failVersions: 1});
    await reopened.settle();
    await reopened.openSelector();
    assert.equal(reopened.fetches(), 2);
    // Nothing opens once the reader has closed the selector or typed another
    // ref while versions.json or pages.json loads, and a failure then does
    // not reopen the selector.
    for (const [hold, ref, failPages, failVersions] of [['versions.json', 'abcdef0'], ['versions.json', 'abcdef0', false, 1],
                                                        ['pages.json', 'v0.1.0'], ['pages.json', 'v0.1.0', true]]) {
        for (const act of ['close', 'reopen', 'type', 'retype']) {
            const slow = page(end, {pathToRoot: '../', hold, failPages, failVersions});
            await slow.settle();
            const submitted = slow.submit(ref);
            await slow.settle();
            const input = slow.dialog.querySelector('input');
            const typed = [];
            if (act === 'close') slow.dialog.close();
            else if (act === 'reopen') {
                slow.dialog.close();
                await slow.settle();
                slow.dialog.open = true;
            } else {
                input.value = ref.slice(0, -1) + '2';
                typed.push(input.oninput());
            }
            if (act === 'retype') {
                input.value = ref;
                typed.push(input.oninput());
            }
            // The data arrives in the same task as the reader's action.
            slow.release();
            await Promise.all([submitted, ...typed]);
            await slow.settle();
            const name = [hold, act, failPages, failVersions].join(' ');
            assert.deepEqual(slow.events, [], name);
            assert.ok(!slow.dialog.querySelector('[role=status]').textContent, name);
        }
    }
    // Of two rows of the list chosen while pages.json loads, only the second opens.
    const twice = page(end, {pathToRoot: '../', hold: 'pages.json'});
    await twice.openSelector();
    const [first, second] = ['v0.1.0', 'main'].map(version => twice.row(version).onclick());
    twice.release();
    await Promise.all([first, second]);
    assert.deepEqual(twice.events, ['dialog shown', 'assign ' + site + 'en/examples/end.html']);
    // The language switch finds the page named without .html, and nothing for
    // a name that only an object property has; the 404 page is no article.
    assert.equal(page(end, {pathToRoot: '../'}).lang, site + 'ja/examples/end.html');
    assert.equal(page(site + 'en/%63onstructor').lang, site + 'ja/?missing=page');
    assert.equal(await page(site + 'en/404').open('v0.1.0'), 'assign ' + site + 'v0.1.0/en/');
    // A promise that never settles would end the process early with status 0.
    console.log('all cases ran');
})().catch(error => { console.log(error); process.exit(1); });
"""], input=script, text=True, check=True, capture_output=True)
        self.assertIn("all cases ran", result.stdout)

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
            (site / "ja/vrf.html").write_text("vrf")
            (site / "en").mkdir()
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
                # As on Pages, a name without .html gets the file.
                self.assertEqual(get("/Vinbero/ja/vrf"), (200, "vrf"))
                self.assertEqual(get("/Vinbero/ja/index"), (200, "home"))
                self.assertEqual(get("/Vinbero/commit/0123456/ja/a.html"), (404, "not found page"))
                self.assertEqual(get("/Vinbero/en/"), (404, "not found page"))
                self.assertEqual(get("/ja/"), (404, "not found page"))
                server.shutdown()

    def test_figure_markers_in_examples_remain_literal(self):
        line = "![Example](../../figures/svg/test.svg){#fig:example}"
        links = build.Links(lang="ja", own={})
        src = build.Source(ROOT, "main")
        result = build.transform_markdown(f"{line}\n```sh\n{line}\n```\n", "docs/design/ja/x.md", "x.md",
                                          {"example": ("1.1", "x.md")}, links, src)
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
            parse_text(text, "en", lambda path: True)

    def test_pull_requests_build_head_only(self):
        # "" is false in a GitHub expression: `cond && '' || x` always gives x.
        workflow = (ROOT / ".github/workflows/pages.yml").read_text()
        self.assertIn("SITE_VERSIONS: ${{ github.event_name != 'pull_request' && '1' || '' }}", workflow)
        self.assertEqual(workflow.count("run: make site-check"), 1)
        # Both modes build once with strict parity and check the resulting books.
        for versions, flags in (("", ""), ("1", " --all-versions")):
            plan = subprocess.check_output(
                ["make", "-n", "site-check", f"SITE_VERSIONS={versions}"], cwd=ROOT, text=True)
            builds = [line.rstrip() for line in plan.splitlines() if "docs/website/build.py" in line]
            self.assertEqual(builds, [f"python3 docs/website/build.py --strict{flags}"])
            self.assertIn("python3 docs/website/check_site.py", plan)

    def test_deploys_publish_the_newest_main(self):
        # Pushes and manual publishes of main share a queue. A manual preview
        # of main must not replace a pending deployment.
        workflow = (ROOT / ".github/workflows/pages.yml").read_text()
        head = workflow[workflow.index("\nconcurrency:"):workflow.index("\njobs:")]
        self.assertIn("group: ${{ github.workflow }}-"
                      "${{ github.event_name == 'workflow_dispatch' && !inputs.publish && 'preview-' || '' }}"
                      "${{ github.event.pull_request.number || github.ref }}", head)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", head)
        self.assertNotIn("run_id", head)
        # A second, job-level group would again order the deploys by the
        # time their builds finish.
        self.assertEqual(workflow.count("concurrency:"), 1)

    def test_each_page_names_its_source_file(self):
        sources = {lang: build.page_sources(parse_outline(ROOT, lang)) for lang in ("ja", "en")}
        self.assertEqual(sources["ja"]["intro.html"], "docs/ja/README.md")
        self.assertEqual(sources["en"]["intro.html"], "docs/en/README.md")
        self.assertEqual(sources["ja"]["vrf.html"], "docs/design/ja/vrf.md")
        self.assertEqual(sources["en"]["vrf.html"], "docs/design/en/vrf.md")
        self.assertEqual(sources["ja"]["examples/end.html"], "examples/end/README.ja.md")
        self.assertEqual(sources["en"]["examples/end.html"], "examples/end/README.md")
        # Chapter pages and the print page have no source file.
        self.assertFalse(any(name.startswith("part") or name == "print.html" for name in sources["ja"]))

    def test_the_404_page_carries_the_sources_and_the_releases(self):
        page = sitepages.not_found_page(
            "/Vinbero/", {"ja": {"vrf.html": "docs/design/ja/<vrf>.md"}}, ["v0.1.0"], "run();")
        self.assertIn('<script>const siteData = {"root":"/Vinbero/","sources":{"ja":{"vrf.html":'
                      '"docs/design/ja/\\u003cvrf>.md"}},"releases":["v0.1.0"]};\nrun();</script>', page)
        self.assertIn('href="/Vinbero/ja/css/variables.css"', page)
        self.assertIn('name="robots" content="noindex"', page)
        with self.assertRaises(ValueError):
            sitepages.not_found_page("/", {}, [], "x = '</script>';")

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_gtp_args_lab(self):
        script = (WEBSITE_DIR / "lab-models.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", script + """
const assert = require('node:assert/strict');
const {gtpArgs} = VinberoLabs;
// GTP4 9-byte layout: [IPv4 DA 4B][QFI(6)|R(1)|U(1) 1B][TEID 4B] at offset 6 (valid up to 7).
const g4 = gtpArgs('gtp4', '192.0.2.10', 0x12345678, 9, 1, 6);
assert.equal(g4.dropped, false);
assert.equal(g4.argsLen, 9);
assert.equal(g4.maxOffset, 7);
// 3GPP TS 38.415 PSC: (rqi<<6)|qfi = 0x49; RFC 9433 Args.Mob.Session: (qfi<<2)|(rqi<<1) = 0x26.
assert.equal(g4.pscByte, 0x49);
assert.equal(g4.mobByte, 0x26);
assert.equal(g4.gtpuBytes, 16);
assert.deepEqual(g4.words, ['fc00', '0200', '0001', 'c000', '020a', '2612', '3456', '7800']);
assert.equal(g4.sid, 'fc00:200:1:c000:20a:2612:3456:7800');
// Boundary: offset 7 succeeds for GTP4, offset 8 drops (STATS_GTP_DROP).
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 0, 0, 7).dropped, false);
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 0, 0, 7).gtpuBytes, 8);
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 0, 0, 8).dropped, true);
// GTP6 5-byte layout: [QFI|R|U 1B][TEID 4B] valid up to offset 11, offset 12 drops.
const g6 = gtpArgs('gtp6', '', 0xdeadbeef, 5, 0, 11);
assert.equal(g6.dropped, false);
assert.equal(g6.argsLen, 5);
assert.equal(g6.maxOffset, 11);
assert.equal(g6.pscByte, 0x05);
assert.equal(g6.mobByte, 0x14);
assert.equal(g6.gtpuBytes, 16);
assert.deepEqual(g6.words, ['fc00', '0200', '0001', '0000', '0000', '0014', 'dead', 'beef']);
assert.equal(gtpArgs('gtp6', '', 0xdeadbeef, 5, 0, 12).dropped, true);
// Invalid inputs return null.
assert.equal(gtpArgs('gtp5', '192.0.2.10', 1, 0, 0, 6), null);
assert.equal(gtpArgs('gtp4', '999.0.0.1', 1, 0, 0, 6), null);
assert.equal(gtpArgs('gtp4', '192.0.2.10', -1, 0, 0, 6), null);
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 64, 0, 6), null);
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 0, 2, 6), null);
assert.equal(gtpArgs('gtp4', '192.0.2.10', 1, 0, 0, -1), null);
"""], check=True)

    def test_every_example_and_sdk_example_is_in_both_outlines(self):
        ja_pages = {p.repo_path for p in parse_outline(ROOT, "ja").pages()}
        en_pages = {p.repo_path for p in parse_outline(ROOT, "en").pages()}

        for readme in sorted((ROOT / "examples").glob("*/README.md")):
            rel_en = readme.relative_to(ROOT).as_posix()
            rel_ja = readme.with_name("README.ja.md").relative_to(ROOT).as_posix()
            self.assertTrue((ROOT / rel_ja).is_file(), f"missing Japanese README: {rel_ja}")
            self.assertIn(rel_en, en_pages, f"missing from docs/OUTLINE.en.md: {rel_en}")
            self.assertIn(rel_ja, ja_pages, f"missing from docs/OUTLINE.md: {rel_ja}")

        for readme in sorted((ROOT / "examples/interop-clab/scenarios").glob("*/README.md")):
            rel_en = readme.relative_to(ROOT).as_posix()
            rel_ja = readme.with_name("README.ja.md").relative_to(ROOT).as_posix()
            self.assertTrue((ROOT / rel_ja).is_file(), f"missing Japanese README: {rel_ja}")
            self.assertIn(rel_en, en_pages, f"missing from docs/OUTLINE.en.md: {rel_en}")
            self.assertIn(rel_ja, ja_pages, f"missing from docs/OUTLINE.md: {rel_ja}")

        for ex_dir in sorted(p for p in (ROOT / "sdk/examples").iterdir() if p.is_dir()):
            if not ((ex_dir / "Makefile").is_file() or (ex_dir / "go.mod").is_file()):
                continue
            rel_en = (ex_dir / "README.md").relative_to(ROOT).as_posix()
            rel_ja = (ex_dir / "README.ja.md").relative_to(ROOT).as_posix()
            self.assertTrue((ROOT / rel_en).is_file(), f"missing SDK example README: {rel_en}")
            self.assertTrue((ROOT / rel_ja).is_file(), f"missing SDK example Japanese README: {rel_ja}")
            self.assertIn(rel_en, en_pages, f"missing from docs/OUTLINE.en.md: {rel_en}")
            self.assertIn(rel_ja, ja_pages, f"missing from docs/OUTLINE.md: {rel_ja}")

    def test_seo_alternates_llms_txt_and_sitemap(self):
        outlines = {lang: parse_outline(ROOT, lang) for lang in ("ja", "en")}
        llms = sitepages.llms_txt("/Vinbero/", outlines)
        self.assertIn("# Vinbero Documentation", llms)
        self.assertIn("## English Documentation", llms)
        self.assertIn("## 日本語ドキュメント", llms)
        self.assertIn("https://profile.takemio.net/Vinbero/en/cli.html", llms)
        self.assertIn("https://profile.takemio.net/Vinbero/ja/cli.html", llms)

        xml_text = sitepages.sitemap_xml("/Vinbero/", outlines)
        tree = ET.fromstring(xml_text)
        locs = {el.text for el in tree.iterfind(".//{http://www.sitemaps.org/schemas/sitemap/0.9}loc")}
        self.assertIn("https://profile.takemio.net/Vinbero/", locs)
        self.assertIn("https://profile.takemio.net/Vinbero/en/", locs)
        self.assertIn("https://profile.takemio.net/Vinbero/ja/", locs)
        self.assertIn("https://profile.takemio.net/Vinbero/en/cli.html", locs)
        self.assertIn("https://profile.takemio.net/Vinbero/ja/lab_gtp.html", locs)

        with tempfile.TemporaryDirectory() as tmp:
            vdir = Path(tmp)
            for lang in ("ja", "en"):
                (vdir / lang).mkdir()
                for name in ("index.html", "intro.html", "cli.html"):
                    (vdir / lang / name).write_text(
                        '<html><head><meta name="description" content=""></head><body><main></main></body></html>',
                        encoding="utf-8",
                    )
            rows = sitepages.page_map(outlines)
            build.inject_page_metadata(vdir, outlines, rows)
            en_cli = (vdir / "en/cli.html").read_text(encoding="utf-8")
            self.assertIn('<meta name="description" content="All 20 command groups', en_cli)
            self.assertIn('<link rel="alternate" hreflang="en" href="cli.html">', en_cli)
            self.assertIn('<link rel="alternate" hreflang="ja" href="../ja/cli.html">', en_cli)
            ja_index = (vdir / "ja/index.html").read_text(encoding="utf-8")
            self.assertIn('<link rel="alternate" hreflang="en" href="../en/index.html">', ja_index)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_reader_japanese_nfkc_and_frequency_ranking(self):
        script = (WEBSITE_DIR / "reader.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const document = {
    documentElement: {lang: 'ja'},
    getElementById(id) { return id.startsWith('search') ? {setAttribute() {}} : null; },
    querySelector() { return null; },
};
class Index { search(q, o) { return [q, o]; } }
const window = {elasticlunr: {Index}};
""" + script + """
const book = new Index();
book.documentStore = {docs: {
    1: {title: '概要', body: 'VRF を一度だけ扱う。'},
    2: {title: '詳細', body: 'VRF の経路と VRF の分離と VRF の表を比較する。'},
    3: {title: 'VRF オブジェクト', body: '設計の説明'},
}};
// Full-width ASCII triggers NFKC normalization and ranks title match > high body frequency > single body mention.
assert.deepEqual(book.search('ＶＲＦ').map(r => r.ref), ['3', '2', '1']);
assert.deepEqual(book.search('vrf', {expand: true}), ['vrf', {expand: true}]);
"""], check=True)

    @unittest.skipUnless(shutil.which("node"), "requires Node.js")
    def test_sidebar_breadcrumb_and_github_source_footer(self):
        script = (WEBSITE_DIR / "sidebar-fold.js").read_text(encoding="utf-8")
        subprocess.run(["node", "-e", """
const assert = require('node:assert/strict');
const script = require('node:fs').readFileSync(0, 'utf8');
function makeEl(tag, attrs = {}) {
    const el = {
        tag,
        className: '',
        textContent: attrs.textContent || '',
        children: [],
        attrs: {...attrs},
        classList: {
            set: new Set(attrs.classes || []),
            add(c) { this.set.add(c); },
            contains(c) { return this.set.has(c); },
            toggle(c, f) { if (f) this.set.add(c); else this.set.delete(c); },
        },
        setAttribute(k, v) { this.attrs[k] = String(v); },
        getAttribute(k) { return this.attrs[k] ?? null; },
        append(...nodes) { this.children.push(...nodes); },
        prepend(...nodes) { this.children.unshift(...nodes); },
        before(node) { this.beforeNodes = [...(this.beforeNodes || []), node]; },
        after(node) { this.afterNodes = [...(this.afterNodes || []), node]; },
        querySelector(sel) { return this._qs ? this._qs(sel) : null; },
        querySelectorAll() { return []; },
        closest(sel) { return this._closest ? this._closest(sel) : null; },
        contains(node) { return this._contains ? this._contains(node) : false; },
        scrollIntoView() {},
    };
    return el;
}
const partItem = makeEl('li', {classes: ['chapter-item']});
partItem.firstElementChild = {textContent: 'Part 2: Design'};
const chLink = makeEl('a', {href: 'part2-ch3.html', textContent: 'Routing and SRv6'});
const chItem = makeEl('li', {classes: ['chapter-item']});
chItem._qs = s => s === 'a[href]' ? chLink : null;
const partOl = makeEl('ol', {classes: ['section']});
const partWrap = {previousElementSibling: partItem};
partOl.parentElement = partWrap;
const chOl = makeEl('ol', {classes: ['section']});
const chWrap = {previousElementSibling: chItem};
chOl.parentElement = chWrap;
chItem._closest = s => s === 'ol.section' ? partOl : null;
partItem._closest = () => null;
const active = makeEl('a', {href: 'bgp_operations.html', textContent: 'BGP operations'});
active._closest = s => s === 'ol.section' ? chOl : null;
const sidebar = makeEl('nav');
sidebar._qs = s => s === 'a.active' ? active : null;
sidebar._contains = node => node === chOl || node === partOl;
const mainEl = makeEl('main');
const h1 = makeEl('h1', {textContent: 'BGP operations'});
h1.parentElement = mainEl;
const document = {
    readyState: 'complete',
    baseURI: 'https://profile.takemio.net/Vinbero/en/bgp_operations.html',
    documentElement: {lang: 'en'},
    createElement: tag => makeEl(tag),
    getElementById: id => id === 'sidebar' ? sidebar : null,
    querySelector: sel => sel === 'main > h1' ? h1 : sel === '.menu-title' ? {textContent: 'Vinbero'} : null,
    querySelectorAll: () => [],
};
const location = new URL('https://profile.takemio.net/Vinbero/en/bgp_operations.html');
const docsBook = {
    version: 'main',
    commit: '1234567890abcdef1234567890abcdef12345678',
    lang: 'en',
    sources: {'bgp_operations.html': 'docs/design/en/bgp_operations.md'},
};
require('node:vm').runInNewContext(script, {
    document, location, URL, docsBook, path_to_root: '', localStorage: {getItem() { return null; }, setItem() {}},
});
assert.equal(h1.beforeNodes.length, 1);
const crumb = h1.beforeNodes[0];
assert.equal(crumb.className, 'page-breadcrumb');
assert.deepEqual(crumb.children.map(c => c.textContent), ['Part 2: Design', ' / ', 'Routing and SRv6']);
assert.equal(crumb.children[2].tag, 'a');
assert.equal(crumb.children[2].href, 'part2-ch3.html');
assert.equal(mainEl.children.length, 1);
const footer = mainEl.children[0];
assert.equal(footer.className, 'page-source-footer');
assert.equal(footer.children[0].href, 'https://github.com/takehaya/Vinbero/blob/1234567890abcdef1234567890abcdef12345678/docs/design/en/bgp_operations.md');
assert.equal(footer.children[0].textContent, 'View page source on GitHub');
"""], input=script, text=True, check=True)


if __name__ == "__main__":
    unittest.main()
