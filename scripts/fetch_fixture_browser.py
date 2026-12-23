#!/usr/bin/env python3
"""Fetch advisory fixtures through a real Chromium, for sites that reject plain HTTP clients.

    pip install playwright && playwright install chromium
    python scripts/fetch_fixture_browser.py AA26-281A AA26-293A AA24-249A [--out tests/fixtures] [--force] [--headless]

For each advisory: navigate to the page, keep the HTML exactly as the server
sent it (the navigation response body, not a DOM serialization), discover the
STIX sidecar links, navigate to each and keep those bytes too, then write the
standard fixture layout via ``dstix.cli.write_fixture``.

Runs headed by default; a visible window is the least likely to be challenged.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dstix.cli import SIDECAR_FILENAMES, _advisory_url, write_fixture  # noqa: E402
from dstix.fetch import discover_sidecars  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("refs", nargs="+", metavar="URL_OR_CODE")
    ap.add_argument("--out", default="tests/fixtures")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--headless", action="store_true", help="run Chromium without a window (more likely to be challenged)")
    args = ap.parse_args(argv)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("playwright not installed: pip install playwright && playwright install chromium", file=sys.stderr)
        return 1

    failures = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=args.headless)
        page = browser.new_page()
        for ref in args.refs:
            url = _advisory_url(ref)
            resp = page.goto(url, wait_until="domcontentloaded")
            if resp is None or resp.status != 200:
                print(f"{ref}: HTTP {resp.status if resp else '?'} for {url}", file=sys.stderr)
                failures += 1
                continue
            html = resp.text()
            sidecars: list[tuple[str, str, bytes]] = []
            for sc in discover_sidecars(html, url):
                r = page.goto(sc.url, wait_until="commit")
                if r is None or r.status != 200:
                    print(f"{ref}: warning: HTTP {r.status if r else '?'} for {sc.url}", file=sys.stderr)
                    continue
                sidecars.append((SIDECAR_FILENAMES[sc.kind], sc.url, r.body()))
            try:
                out = write_fixture(Path(args.out), url, html, sidecars, args.force, note="via Playwright Chromium")
            except (ValueError, FileExistsError) as exc:
                print(f"{ref}: {exc}", file=sys.stderr)
                failures += 1
                continue
            print(f"wrote {out} ({len(sidecars)} sidecar file(s), page {len(html):,} chars)")
        browser.close()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
