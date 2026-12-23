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


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("directory", nargs="?", default="build/site")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--prefix", default="/", help="URL path of the site, such as /Vinbero/")
    args = parser.parse_args()
    prefix = "/" + args.prefix.strip("/") + "/" if args.prefix.strip("/") else "/"
    handler = functools.partial(PagesHandler, directory=args.directory, prefix=prefix)
    with ThreadingHTTPServer((args.bind, args.port), handler) as server:
        print(f"Serving {args.directory} at http://{args.bind}:{args.port}{prefix}", flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
