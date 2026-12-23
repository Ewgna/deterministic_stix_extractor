"""Retrieve advisory pages and discover their STIX sidecar links.

cisa.gov sits behind Akamai's bot filter, which answered ``403 Access Denied``
to urllib and curl from both a datacenter and a residential (Starlink) network
on 2026-12-23, regardless of User-Agent. A real browser engine gets through, so
fixtures are normally fetched with ``scripts/fetch_fixture_browser.py``
(Playwright + Chromium). ``load_html`` also accepts a saved file; nothing
downstream cares how the bytes arrived.
"""

from __future__ import annotations

import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path

# A browser-style UA: cisa.gov sits behind Akamai, which answers 403 to
# unfamiliar agents from some networks. The content is public.
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
TIMEOUT_S = 30

#: Any href containing "stix" and ending in one of these is a sidecar.
_SIDECAR_SUFFIXES = (".json", ".xml", ".stix")


class FetchError(RuntimeError):
    """Raised when a page or sidecar cannot be retrieved."""


@dataclass(frozen=True)
class Sidecar:
    url: str
    kind: str  # "json" | "xml" | "stix1"


def fetch_bytes(url: str) -> bytes:
    """GET ``url`` with a plain User-Agent. Raises :class:`FetchError` on any failure."""
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as resp:  # noqa: S310 (https only, caller-supplied)
            return resp.read()
    except urllib.error.HTTPError as exc:
        hint = " (Akamai bot filter rejects non-browser clients; use scripts/fetch_fixture_browser.py)" if exc.code == 403 else ""
        raise FetchError(f"HTTP {exc.code} for {url}{hint}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise FetchError(f"could not fetch {url}: {exc}") from exc


def load_html(source: str) -> tuple[str, str]:
    """Return ``(html_text, canonical_url)`` for a URL or a local file path.

    For a local file the canonical URL is derived from an ``<link rel=canonical>``
    tag when present, else the file path as a ``file://`` URL.
    """
    parsed = urllib.parse.urlsplit(source)
    if parsed.scheme in ("http", "https"):
        return fetch_bytes(source).decode("utf-8", errors="replace"), source
    path = Path(source)
    if not path.is_file():
        raise FetchError(f"not a URL and not a file: {source}")
    text = path.read_text(encoding="utf-8", errors="replace")
    return text, _canonical_url(text) or path.resolve().as_uri()


class _LinkCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []
        self.canonical: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.hrefs.append(a["href"])
        elif tag == "link" and a.get("rel") == "canonical" and a.get("href"):
            self.canonical = a["href"]


def _canonical_url(html: str) -> str | None:
    p = _LinkCollector()
    p.feed(html)
    return p.canonical


def discover_sidecars(html: str, base_url: str) -> list[Sidecar]:
    """Find STIX sidecar links in an advisory page.

    Matches on href content rather than a filename template because CISA has
    used at least four conventions: ``X.stix_.json``, ``X-<slug>.stix_.json``,
    ``X-stix.json`` and bare ``X.stix``. Relative hrefs are resolved against
    ``base_url``. Order is preserved; duplicates are dropped.
    """
    p = _LinkCollector()
    p.feed(html)
    out: list[Sidecar] = []
    seen: set[str] = set()
    for href in p.hrefs:
        absolute = urllib.parse.urljoin(base_url, href)
        path = urllib.parse.urlsplit(absolute).path.lower()
        if "stix" not in path or not path.endswith(_SIDECAR_SUFFIXES) or absolute in seen:
            continue
        seen.add(absolute)
        kind = "json" if path.endswith(".json") else "xml" if path.endswith(".xml") else "stix1"
        out.append(Sidecar(absolute, kind))
    return out


_ALERT_CODE = re.compile(r"\b(AA\d{2}-\d{3}[A-Z])\b")


def alert_code_from_url(url: str) -> str | None:
    """``https://www.cisa.gov/.../aa25-141b`` -> ``AA25-141B``."""
    tail = urllib.parse.urlsplit(url).path.rstrip("/").rsplit("/", 1)[-1]
    m = _ALERT_CODE.search(tail.upper())
    return m.group(1) if m else None
