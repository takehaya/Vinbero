#!/usr/bin/env python3
"""Check a local Pages build or a deployment against its expected commit."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from collections.abc import Callable
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

LANGUAGES = ("ja", "en")


def config(content: bytes, name: str) -> dict:
    """Read the JSON object that the builder embeds in a script."""
    _, marker, body = content.partition(f"const {name} = ".encode())
    if marker:
        value, _ = json.JSONDecoder().raw_decode(body.decode())
        if isinstance(value, dict):
            return value
    raise ValueError(f"Missing configuration for {name}")


def check(read: Callable[[str], bytes], prefix: str, commit: str) -> None:
    versions = json.loads(read("versions.json"))
    if not isinstance(versions, list):
        raise ValueError("versions.json must contain a list")
    main = next((v for v in versions if isinstance(v, dict) and v.get("version") == "main"), {})
    if main.get("commit") != commit:
        raise ValueError(f"versions.json reports {main.get('commit')}, expected {commit}")
    languages = main.get("languages")
    if not isinstance(languages, list) or any(lang not in languages for lang in LANGUAGES):
        raise ValueError("versions.json must list both ja and en for main")

    home = read("").decode()
    if config(read("404.html"), "siteData").get("root") != prefix:
        raise ValueError(f"404.html has the wrong site root, expected {prefix}")
    for lang in LANGUAGES:
        if f'href="{lang}/"' not in home:
            raise ValueError(f"site index is missing the link to {lang}/")
        html = read(f"{lang}/").decode()
        if f'<html lang="{lang}"' not in html or "<main>" not in html:
            raise ValueError(f"{lang}/ is not the expected book")
        match = re.search(r'src="(version-switcher\.js\?v=([a-f0-9]{12}))"', html)
        if not match:
            raise ValueError(f"{lang}/ is missing the version switcher")
        script = read(f"{lang}/{match[1]}")
        if hashlib.sha256(script).hexdigest()[:12] != match[2]:
            raise ValueError(f"{lang}/ and its version switcher are from different builds")
        book = config(script, "docsBook")
        expected = {"lang": lang, "version": "main", "commit": commit}
        if any(book.get(k) != v for k, v in expected.items()):
            raise ValueError(f"{lang}/ does not identify itself as main at {commit}")


def local(path: str) -> bytes:
    name = urlsplit(path).path
    if not name or name.endswith("/"):
        name += "index.html"
    return (Path("build/site") / name).read_bytes()


def fetch(url: str) -> bytes:
    request = Request(url, headers={
        "User-Agent": "Vinbero-Site-Check (https://github.com/takehaya/Vinbero)",
        "Cache-Control": "no-cache",
    })
    try:
        with urlopen(request, timeout=10) as response:
            return response.read()
    except (OSError, HTTPException) as exc:
        raise OSError(f"{url}: {exc}") from exc


def verify(url: str | None, commit: str, attempts: int) -> None:
    if url is None:
        prefix = os.environ.get("MDBOOK_SITE_URL", "/").rstrip("/") + "/"
        check(local, prefix, commit)
        return

    parts = urlsplit(url)
    if parts.scheme not in ("https", "http") or not parts.netloc or parts.query or parts.fragment:
        raise ValueError("--url must be an HTTP(S) site root")
    prefix = parts.path.rstrip("/") + "/"

    def read(path: str) -> bytes:
        return fetch(url.rstrip("/") + "/" + path)

    for attempt in range(1, attempts + 1):
        try:
            check(read, prefix, commit)
            return
        except (ValueError, OSError) as exc:
            if attempt == attempts:
                raise
            print(f"Attempt {attempt}: {exc}. Retrying in 5s.", flush=True)
            time.sleep(5)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="full SHA checked out by the build")
    parser.add_argument("--url", help="deployed site root (default: inspect build/site)")
    parser.add_argument("--attempts", type=int, default=1, help="allow time for Pages to update")
    args = parser.parse_args()
    if args.attempts < 1:
        parser.error("--attempts must be positive")

    try:
        verify(args.url, args.commit, args.attempts)
    except (ValueError, OSError) as exc:
        sys.exit(f"Site check failed: {exc}")
    print(f"Verified {args.url or 'build/site'} (ja, en) at {args.commit}")


if __name__ == "__main__":
    main()
