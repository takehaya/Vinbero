#!/usr/bin/env python3
"""Serve the built site the way GitHub Pages does.

A path without a file gets the site's 404.html with status 404, which is how
the permalinks of earlier deployments move to GitHub; a directory without
index.html is not listed; a name without .html gets that file. python3 -m http.server does neither. The site is
served under --prefix, which should match MDBOOK_SITE_URL of the build.
"""
from __future__ import annotations

import argparse
import functools
import os
import subprocess
import tempfile
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class PagesHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, prefix: str, **kwargs):
        self.prefix = prefix
        super().__init__(*args, **kwargs)

    def translate_path(self, path: str) -> str:
        if path.split("?", 1)[0] == self.prefix.rstrip("/"):
            path = self.prefix
        # Outside the prefix nothing exists.
        if not path.startswith(self.prefix):
            return str(Path(self.directory) / "404.html" / "missing")
        local = super().translate_path("/" + path[len(self.prefix):])
        if not os.path.exists(local) and os.path.isfile(local + ".html"):
            return local + ".html"
        return local

    def list_directory(self, path):
        self.send_error(HTTPStatus.NOT_FOUND)
        return None

    def send_error(self, code, message=None, explain=None):
        page = Path(self.directory) / "404.html"
        if code != HTTPStatus.NOT_FOUND or not page.is_file():
            super().send_error(code, message, explain)
            return
        body = page.read_bytes()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def serve(directory: str, bind: str, port: int, prefix: str) -> None:
    prefix = "/" + prefix.strip("/") + "/" if prefix.strip("/") else "/"
    handler = functools.partial(PagesHandler, directory=directory, prefix=prefix)
    with ThreadingHTTPServer((bind, port), handler) as server:
        url = f"http://{bind}:{server.server_port}{prefix}"
        print(f"Serving {directory} at {url}", flush=True)
        print(f"日本語  {url}ja/\nEnglish {url}en/", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


def preview(run: int, attempt: int, port: int) -> None:
    """Serve a single Actions artifact without replacing the local build."""
    with tempfile.TemporaryDirectory(prefix="vinbero-preview-") as directory:
        try:
            subprocess.run(["gh", "run", "download", str(run), "--name", f"docs-preview-{attempt}",
                            "--dir", directory], check=True)
        except FileNotFoundError:
            raise SystemExit("Install the GitHub CLI (gh) or extract the preview ZIP manually.") from None
        except subprocess.CalledProcessError:
            raise SystemExit("Check gh auth status, the run and attempt numbers, and artifact expiry.") from None
        for path in ("versions.json", "ja/index.html", "en/index.html"):
            if not (Path(directory) / path).is_file():
                raise SystemExit(f"Preview is missing {path}")
        serve(directory, "127.0.0.1", port, "/Vinbero/")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", nargs="?", help="local site directory (default: build/site)")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--bind", help="local server address (default: 127.0.0.1)")
    parser.add_argument("--prefix", help="URL path of the site, such as /Vinbero/")
    parser.add_argument("--preview", type=int, nargs=2, metavar=("RUN_ID", "ATTEMPT"),
                        help="download a Pages preview with gh and serve it on localhost")
    args = parser.parse_args()
    if args.preview:
        if args.directory or args.bind or args.prefix:
            parser.error("--preview uses a temporary directory on 127.0.0.1 under /Vinbero/")
        if min(args.preview) < 1:
            parser.error("RUN_ID and ATTEMPT must be positive")
        preview(*args.preview, port=args.port)
    else:
        serve(args.directory or "build/site", args.bind or "127.0.0.1", args.port, args.prefix or "/")


if __name__ == "__main__":
    main()
