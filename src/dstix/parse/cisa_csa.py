"""CISA Cybersecurity Advisory (AAyy-dddL) page -> metadata + candidates.

Shapes this targets were observed on six real advisories (SPEC §2.1 and
``tests/fixtures/*/SOURCE``). Where the IOCs live, in order of how often:

* an H2 whose text contains "indicator" or "IOC" ("Indicators of Compromise",
  "Appendix B: Indicators of Compromise"): every table and one-value-per-line
  list in it is read;
* **typed tables anywhere** on the page, i.e. tables whose column headers name
  a kind ("IP Address", "Domain Name", "MD5 (Functional)", "Hash (MD5, SHA1, or
  SHA 256)", "IOC"): only the typed columns are read, so a "Description" column
  never leaks prose;
* **vertical property tables** ("MD5 | <hash>" rows) in malware-analysis
  appendices: a row whose first cell is a hash-algorithm label is read with that
  label;
* **inline labeled hashes** in prose anywhere ("(MD5: 896e…)"), **bare
  hash-shaped table cells** anywhere, and **single-token ``<code>`` spans**
  anywhere ("downloads load2022.exe from ``<code>smm2021.net</code>``").

Rules of thumb baked in:

* The publication's own type label is a hint, never truth: shape decides the
  algorithm and a disagreement is recorded on the candidate (``label_conflict``).
* A "Domain" column holding ``https://3proxy[.]ru`` yields the domain, not a
  URL; a "URL" column keeps the URL. Header hints coerce, they do not invent.
* File names are never emitted (``file:name`` is Phase 2); columns headed
  "File"/"Filename" are skipped.
* CVE IDs are swept from the whole page; advisories cite them in Summary and
  Technical Details rather than the IOC section.
* ATT&CK IDs come from tables whose header has an "ID" column.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Iterable, Optional

from ..classify import Classification, classify, is_domain, normalize_label
from ..fetch import alert_code_from_url, discover_sidecars
from ..model import AdvisoryMeta, Candidate, Provenance
from .blocks import Line, Page, Table, reduce_html

_ALERT_CODE = re.compile(r"\b(AA\d{2}-\d{3}[A-Z])\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_ATTACK_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?|TA\d{4})$")
_DATE_FORMATS = ("%B %d, %Y", "%b %d, %Y", "%B %d %Y", "%b %d %Y", "%Y-%m-%d")
_DATE_IN_TEXT = re.compile(r"\b([A-Z][a-z]{2,8}\.? \d{1,2}, \d{4}|\d{4}-\d{2}-\d{2})\b")
_TIME_TAG = re.compile(r'<time[^>]*\sdatetime="(\d{4}-\d{2}-\d{2})', re.I)
_ANNOTATION = re.compile(r"^(?P<value>\S+)\s*\((?P<note>[^()]*)\)\s*$")
_SPLIT = re.compile(r"[\s,;]+")
_INLINE_HASH = re.compile(
    r"\b(MD5|SHA-?1|SHA-?256|SHA-?512|SHA3-256|SHA3-512|SSDEEP|TLSH)\s*[:=]\s*([A-Za-z0-9:+/]{16,})", re.I
)

#: Column-header words -> what the column holds. First match in this order wins.
_HEADER_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"description|purpose|use\b|notes?\b|comment|context|detail|observation|command", re.I), "skip"),
    (re.compile(r"file\s*name|^file$|filename|binary|executable|dll|tool", re.I), "skip"),
    (re.compile(r"md5|sha-?1\b|sha-?256|sha-?512|sha3|ssdeep|tlsh|\bhash", re.I), "hash"),
    (re.compile(r"\bip\b|ip\s*address|ipv[46]", re.I), "ip"),
    (re.compile(r"domain|host\s*name|hostname|fqdn", re.I), "domain"),
    (re.compile(r"\burl\b|uri\b|link", re.I), "url"),
    (re.compile(r"e-?mail", re.I), "email"),
    (re.compile(r"\bioc|indicator|observable", re.I), "any"),
)

#: Keys of a "Advisory at a Glance" table (newer template) that carry dates.
_GLANCE_RELEASED = ("original publication", "release date", "publication date", "date published", "published")
_GLANCE_MODIFIED = ("last update", "last updated", "last revised", "updated")


class ParseError(ValueError):
    """The page does not look like a CISA advisory."""


@dataclass
class ParseResult:
    meta: AdvisoryMeta
    candidates: list[Candidate] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    attack_ids: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def observables(self) -> list[Candidate]:
        return [c for c in self.candidates if c.is_observable]


# --- dates and metadata ------------------------------------------------------

def parse_date(text: str) -> Optional[date]:
    """``May 21, 2025`` / ``Aug. 18, 2026`` / ``Sept. 5, 2025`` / ``2024-09-05`` -> date."""
    text = text.strip().rstrip(".")
    text = re.sub(r"^([A-Za-z]{3,4})\.", r"\1", text)
    text = re.sub(r"^Sept\b", "Sep", text)
    for fmt in _DATE_FORMATS:
        try:
            return datetime.strptime(text, fmt).date()
        except ValueError:
            continue
    return None


def _labeled_value(lines: list[Line], label: str) -> Optional[str]:
    """Value following a label rendered as its own line, or on the same line."""
    for i, line in enumerate(lines):
        text = line.text
        if text.lower() == label.lower() and i + 1 < len(lines):
            return lines[i + 1].text
        if text.lower().startswith(label.lower()):
            rest = text[len(label):].strip(" :")
            if rest:
                return rest
    return None


def _glance_dates(page: Page, keys: tuple[str, ...]) -> list[date]:
    """Dates from two-column key/value tables (the "Advisory at a Glance" block)."""
    out: list[date] = []
    for table in page.tables():
        rows = [table.header] + table.rows if len(table.header) == 2 else table.rows
        for row in rows:
            if len(row) >= 2 and row[0].strip().lower().rstrip(":") in keys:
                d = parse_date(row[1])
                if d:
                    out.append(d)
    return out


def _version_dates(page: Page) -> list[date]:
    out: list[date] = []
    for line in page.lines():
        if "version history" not in line.section.lower():
            continue
        for m in _DATE_IN_TEXT.finditer(line.text):
            d = parse_date(m.group(1))
            if d:
                out.append(d)
    return out


def extract_meta(page: Page, html: str, url: str) -> AdvisoryMeta:
    lines = page.lines()
    code_text = _labeled_value(lines, "Alert Code") or alert_code_from_url(url) or ""
    m = _ALERT_CODE.search(code_text.upper())
    if not m:
        raise ParseError("no alert code found on page or in URL")
    code = m.group(1)

    released: Optional[date] = None
    released_text = _labeled_value(lines, "Release Date")
    if released_text:
        released = parse_date(released_text)
    if released is None:
        glance = _glance_dates(page, _GLANCE_RELEASED)
        released = min(glance) if glance else None
    if released is None:
        # Older pages render the date only inside <time datetime="…">; the first
        # <time> on an advisory page is the page's own date, later ones belong
        # to "Related Advisories" teasers.
        tm = _TIME_TAG.search(html)
        released = date.fromisoformat(tm.group(1)) if tm else None
    if released is None:
        raise ParseError("no publication date found (Release Date, Advisory at a Glance, or <time>)")

    candidates = _glance_dates(page, _GLANCE_MODIFIED) + _version_dates(page) + [released]
    return AdvisoryMeta(
        alert_code=code,
        title=page.title,
        url=url,
        released=released,
        modified=max(candidates),
        sidecar_urls=[s.url for s in discover_sidecars(html, url)],
    )


# --- candidates --------------------------------------------------------------

def _is_ioc_section(section: str) -> bool:
    s = section.lower()
    return "indicator" in s or "ioc" in s


def _column_hint(header: str) -> Optional[str]:
    for pattern, hint in _HEADER_HINTS:
        if pattern.search(header):
            return hint
    return None


def _split_annotation(cell: str) -> tuple[str, Optional[str]]:
    m = _ANNOTATION.match(cell.strip())
    return (m.group("value"), m.group("note").strip() or None) if m else (cell.strip(), None)


def _coerce(c: Classification, hint: Optional[str]) -> Optional[Classification]:
    """Apply a header hint to a shape classification.

    Returns ``None`` when the value should be dropped under this hint.
    """
    if hint in (None, "any"):
        return c if c.is_observable else None
    if hint == "hash":
        return c if c.kind == "hash" else None
    if hint == "ip":
        if c.kind in ("ipv4", "ipv6"):
            return c
        if c.kind == "url":
            host = re.sub(r"^[a-z]+://", "", c.value).split("/", 1)[0].split(":")[0]
            ip = classify(host)
            return ip if ip.kind in ("ipv4", "ipv6") else None
        return None
    if hint == "domain":
        if c.kind == "domain":
            return c
        if c.kind == "url":
            host = re.sub(r"^[a-z]+://", "", c.value).split("/", 1)[0].split(":")[0]
            tail = re.sub(r"^[a-z]+://[^/]+", "", c.value)
            if tail in ("", "/") and is_domain(host, defanged=True):
                return Classification("domain", host)
            return c  # a real URL in a "Domain" column stays a URL
        return None
    if hint == "url":
        return c if c.kind in ("url", "domain") else None
    if hint == "email":
        return c if c.kind == "email" else None
    return None


def _cell_candidates(cell: str, hint: Optional[str], label: Optional[str], prov: Provenance) -> Iterable[Candidate]:
    value, note = _split_annotation(cell)
    for token in _SPLIT.split(value):
        if not token:
            continue
        c = classify(token, label)
        c = _coerce(c, hint if hint else ("hash" if label else None))
        if c is None:
            continue
        yield Candidate(c.kind, c.value, prov, c.algorithm, note, c.label_conflict)


def _table_candidates(table: Table, in_ioc_section: bool) -> Iterable[Candidate]:
    header = [h.strip() for h in table.header]
    hints = [_column_hint(h) for h in header]
    type_col = next((i for i, h in enumerate(header) if h.lower() in ("type", "hash type", "algorithm", "hash algorithm")), None)
    typed = any(h not in (None, "skip") for h in hints)

    # Vertical key/value table ("MD5 | <hash>" rows): no header row, or a
    # two-column header that is itself such a row.
    kv_table = not header or (
        len(header) == 2 and (normalize_label(header[0]) is not None or _column_hint(header[0]) not in (None, "skip"))
    )
    rows = ([header] + table.rows) if (kv_table and len(header) == 2) else table.rows

    for r, row in enumerate(rows, start=1):
        prov = Provenance(table.section, table.container, r)
        if kv_table and len(row) >= 2:
            key, value = row[0].strip(), row[1].strip()
            if normalize_label(key):
                yield from _cell_candidates(value, "hash", key, prov)
                continue
            key_hint = _column_hint(key)
            if key_hint not in (None, "skip") and len(_SPLIT.split(value)) <= 3:
                yield from _cell_candidates(value, key_hint, None, prov)
                continue
        if not typed and not in_ioc_section:
            continue
        label = row[type_col] if type_col is not None and type_col < len(row) else None
        hash_label = normalize_label(label) is not None
        for col, cell in enumerate(row):
            if col == type_col or not cell:
                continue
            if hash_label:
                # The row's Type cell says "MD5": every other cell is a hash
                # candidate, whatever the column header ("Executables") says.
                yield from _cell_candidates(cell, "hash", label, prov)
                continue
            hint = hints[col] if col < len(hints) else None
            if hint == "skip" or (hint is None and not in_ioc_section):
                continue
            yield from _cell_candidates(cell, hint, None, prov)


def _line_candidates(line: Line) -> Iterable[Candidate]:
    """One-value-per-line IOC lists inside an IOC section."""
    text = line.text.strip()
    value, note = _split_annotation(text)
    if len(text) > 160 or " " in value:
        return
    c = classify(value)
    if c.is_observable:
        yield Candidate(c.kind, c.value, Provenance(line.section, line.container), c.algorithm, note, c.label_conflict)


_HASH_SHAPED = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128})$")


def _code_span_candidates(page: Page) -> Iterable[Candidate]:
    """A single-token ``<code>`` span anywhere that classifies as an observable.

    CISA marks IOCs in prose with ``<code>`` ("downloads load2022.exe from
    ``smm2021.net``"). Multi-token spans are commands and are left alone, which
    keeps ``ping 111.111.111.111`` and URL-encoded exploit payloads out.
    """
    for span in page.code_spans:
        token = span.text.strip().rstrip(".,;:")
        if not token or " " in token:
            continue
        c = classify(token)
        if c.is_observable and c.kind != "hash":
            yield Candidate(c.kind, c.value, Provenance(span.section, "code"), c.algorithm, None, None)


def _bare_hash_cell_candidates(page: Page) -> Iterable[Candidate]:
    """A table cell that is exactly one hash-shaped token, whatever the header."""
    for table in page.tables():
        for r, row in enumerate(table.rows, start=1):
            for cell in row:
                token = cell.strip()
                if _HASH_SHAPED.match(token):
                    c = classify(token)
                    yield Candidate(c.kind, c.value, Provenance(table.section, table.container, r), c.algorithm, None, None)


def _inline_hash_candidates(page: Page) -> Iterable[Candidate]:
    """``(MD5: 896e…)`` style mentions anywhere in prose or table cells."""
    for b in page.blocks:
        if isinstance(b, Line):
            texts = [(b.text, Provenance(b.section, b.container))]
        else:
            texts = [(" | ".join(r), Provenance(b.section, b.container, i)) for i, r in enumerate(b.rows, start=1)]
        for text, prov in texts:
            for m in _INLINE_HASH.finditer(text):
                c = classify(m.group(2).rstrip(".,;)"), m.group(1))
                if c.kind == "hash":
                    yield Candidate(c.kind, c.value, prov, c.algorithm, None, c.label_conflict)


def _attack_ids(page: Page) -> list[str]:
    seen: dict[str, None] = {}
    for table in page.tables():
        id_cols = [i for i, h in enumerate(table.header) if h.strip().lower() == "id"]
        if not id_cols:
            continue
        for row in table.rows:
            for i in id_cols:
                if i < len(row) and _ATTACK_ID.match(row[i].strip()):
                    seen.setdefault(row[i].strip(), None)
    return list(seen)


def parse_advisory(html: str, url: str) -> ParseResult:
    page = reduce_html(html)
    meta = extract_meta(page, html, url)
    result = ParseResult(meta=meta)

    found: list[Candidate] = []
    for table in page.tables():
        found.extend(_table_candidates(table, _is_ioc_section(table.section)))
    for line in page.lines():
        if _is_ioc_section(line.section):
            found.extend(_line_candidates(line))
    found.extend(_inline_hash_candidates(page))
    found.extend(_bare_hash_cell_candidates(page))
    found.extend(_code_span_candidates(page))

    # Deduplicate on (kind, value, algorithm); keep first provenance.
    seen: set[tuple[str, str, Optional[str]]] = set()
    for c in found:
        key = (c.kind, c.value, c.algorithm)
        if key in seen:
            continue
        seen.add(key)
        result.candidates.append(c)

    for c in result.candidates:
        if c.label_conflict:
            result.warnings.append(
                f"{c.provenance.describe()}: value {c.value} labeled {c.label_conflict}, classified {c.algorithm}"
            )

    result.cves = sorted({m.group(0).upper() for m in _CVE.finditer(page.text())})
    result.attack_ids = _attack_ids(page)
    if not result.observables and not result.cves:
        result.warnings.append("no observables or CVEs found; is this a CISA advisory page?")
    return result
