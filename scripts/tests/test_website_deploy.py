"""Regression tests for the checks before and after publishing the books."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

WEBSITE_DIR = Path(__file__).resolve().parents[2] / "docs" / "website"
if str(WEBSITE_DIR) not in sys.path:
    sys.path.insert(0, str(WEBSITE_DIR))

import check_site  # noqa: E402
import serve  # noqa: E402
import sitepages  # noqa: E402

COMMIT = "a" * 40
URL = "https://example.org/Vinbero/"


class TestPublishedBooks(unittest.TestCase):
    def setUp(self):
        langs = ["ja", "en"]
        main = {"version": "main", "commit": COMMIT, "languages": langs}
        self.files = {
            "": sitepages.root_page(langs).encode(),
            "404.html": sitepages.not_found_page("/Vinbero/", {}, [], "").encode(),
            "versions.json": json.dumps([main]).encode(),
        }
        for lang in langs:
            self.book(lang, COMMIT)

    def book(self, lang, commit):
        data = {"version": "main", "lang": lang, "commit": commit}
        script = f"const docsBook = {json.dumps(data)};\n".encode()
        digest = hashlib.sha256(script).hexdigest()[:12]
        path = f"version-switcher.js?v={digest}"
        self.files[f"{lang}/{path}"] = script
        self.files[f"{lang}/"] = (
            f'<html lang="{lang}"><main></main><script src="{path}"></script></html>'
        ).encode()

    def check(self, commit=COMMIT, prefix="/Vinbero/"):
        check_site.check(self.files.__getitem__, prefix, commit)

    def test_wrong_revision_or_mount_point(self):
        self.check()
        with self.assertRaisesRegex(ValueError, "versions.json"):
            self.check(commit="b" * 40)
        with self.assertRaisesRegex(ValueError, "404.html"):
            self.check(prefix="/")

    def test_wrong_language_or_stale_book_despite_fresh_manifest(self):
        self.files["ja/"] = self.files["en/"]
        with self.assertRaisesRegex(ValueError, "ja/"):
            self.check()
        self.book("ja", "b" * 40)
        with self.assertRaisesRegex(ValueError, "ja/"):
            self.check()

    def test_page_and_script_must_match(self):
        script = next(p for p in self.files if p.startswith("en/version-switcher.js"))
        self.files[script] += b"// old response"
        with self.assertRaisesRegex(ValueError, "different builds"):
            self.check()

    @mock.patch("check_site.time.sleep")
    @mock.patch("check_site.fetch")
    def test_live_check_retries_until_both_books_match(self, fetch, sleep):
        versions = [b"[]", self.files["versions.json"]]

        def get(url):
            self.assertTrue(url.startswith(URL))
            path = url.removeprefix(URL)
            return versions.pop(0) if path == "versions.json" else self.files[path]

        fetch.side_effect = get
        with mock.patch("builtins.print"):
            check_site.verify(URL.rstrip("/"), COMMIT, attempts=2)
        sleep.assert_called_once()
        fetch.assert_any_call(URL + "en/")

    @mock.patch("check_site.time.sleep")
    @mock.patch("check_site.fetch", side_effect=OSError("not found"))
    def test_persistent_http_failure_fails_the_run(self, fetch, sleep):
        with mock.patch("builtins.print"), self.assertRaisesRegex(OSError, "not found"):
            check_site.verify(URL, COMMIT, attempts=2)
        self.assertEqual(fetch.call_count, 2)
        sleep.assert_called_once()

    def test_empty_deployment_url_does_not_check_local_files(self):
        with self.assertRaisesRegex(ValueError, "HTTP"):
            check_site.verify("", COMMIT, attempts=1)


class TestPreview(unittest.TestCase):
    @mock.patch.object(serve, "serve")
    @mock.patch.object(subprocess, "run")
    def test_preview_selects_one_attempt_and_cleans_up(self, run, start):
        def download(command, check):
            self.assertTrue(check)
            self.assertEqual(command[:-1], ["gh", "run", "download", "42", "--name", "docs-preview-3", "--dir"])
            directory = Path(command[-1])
            self.assertEqual(list(directory.iterdir()), [])
            for name in ("versions.json", "ja/index.html", "en/index.html"):
                path = directory / name
                path.parent.mkdir(exist_ok=True)
                path.touch()

        run.side_effect = download
        with mock.patch.object(sys, "argv", ["serve.py", "--preview", "42", "3", "--port", "8001"]):
            serve.main()
        directory = run.call_args.args[0][-1]
        start.assert_called_once_with(directory, "127.0.0.1", 8001, "/Vinbero/")
        self.assertFalse(Path(directory).exists())

    @mock.patch.object(serve, "serve")
    @mock.patch.object(subprocess, "run")
    def test_missing_or_incomplete_artifact_never_serves_local_files(self, run, start):
        for error in (FileNotFoundError(), subprocess.CalledProcessError(1, "gh"), None):
            with self.subTest(error=error):
                run.side_effect = error
                with self.assertRaises(SystemExit):
                    serve.preview(42, 1, 8000)
                self.assertFalse(Path(run.call_args.args[0][-1]).exists())
        start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
