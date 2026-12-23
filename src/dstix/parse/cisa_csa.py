"""CISA Cybersecurity Advisory (AAyy-dddL) page -> metadata + candidates.

Shapes this targets are documented in SPEC §2.1 and were observed on
AA25-141B. Rules of thumb baked in here:

* Observables are taken only from the "Indicators of Compromise" section (any
  H2 whose text contains "indicator"), both from tables and from bare lines.
* A table whose "Type" column names a hash algorithm is a hash table; the
  algorithm label is passed to the classifier as a hint and recorded if it
  disagrees with the value's shape.
* A table whose "Type" column is prose ("IP Helper API") is an artifact table:
  CISA lists benign DLL names this way. Its rows are ignored unless a cell
  classifies as a hash, IP, URL or email on its own.
* CVE IDs are swept from the whole page, because advisories cite them in
  Summary and Technical Details rather than the IOC section.
* ATT&CK IDs are collected from tables whose header contains "ID" and whose
  caption or section mentions ATT&CK or a tactic table; returned separately
  (Phase 2 emits them).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Iterable, Optional

from ..classify import Classification, classify, normalize_label
from ..fetch import alert_code_from_url, discover_sidecars
from ..model import AdvisoryMeta, Candidate, Provenance
from .blocks import Line, Page, Table, reduce_html

_ALERT_CODE = re.compile(r"\b(AA\d{2}-\d{3}[A-Z])\b")
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_ATTACK_ID = re.compile(r"^(T\d{4}(?:\.\d{3})?|TA\d{4})$")
_DATE_FORMATS = ("%B %d, %Y", "%b %d, %Y", "%B %d %Y", "%Y-%m-%d")
_DATE_IN_TEXT = re.compile(r"\b([A-Z][a-z]+\.? \d{1,2}, \d{4}|\d{4}-\d{2}-\d{2})\b")
_ANNOTATION = re.compile(r"^(?P<value>\S+)\s*\((?P<note>[^()]*)\)\s*$")
_SPLIT = re.compile(r"[\s,;]+")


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


# --- metadata --------------------------------------------------------------

def parse_date(text: str) -> Optional[date]:
    text = text.strip().rstrip(".").replace("Sept ", "Sep ")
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
    code = _labeled_value(lines, "Alert Code") or alert_code_from_url(url)
    if code:
        m = _ALERT_CODE.search(code.upper())
        code = m.group(1) if m else None
    if not code:
        raise ParseError("no alert code found on page or in URL")
    released_text = _labeled_value(lines, "Release Date")
    released = parse_date(released_text) if released_text else None
    if released is None:
        raise ParseError("no parseable 'Release Date' on page")
    versions = _version_dates(page)
    modified = max(versions + [released])
    return AdvisoryMeta(
        alert_code=code,
        title=page.title,
        url=url,
        released=released,
        modified=modified,
        sidecar_urls=[s.url for s in discover_sidecars(html, url)],
    )


# --- candidates ------------------------------------------------------------

def _is_ioc_section(section: str) -> bool:
    return "indicator" in section.lower() or section.lower().strip() == "iocs"


def _type_column(table: Table) -> Optional[int]:
    for i, h in enumerate(table.header):
        if h.strip().lower() in ("type", "hash type", "algorithm", "hash algorithm"):
            return i
    return None


def _split_annotation(cell: str) -> tuple[str, Optional[str]]:
    m = _ANNOTATION.match(cell.strip())
    return (m.group("value"), m.group("note").strip() or None) if m else (cell.strip(), None)


def _candidates_from_table(table: Table) -> Iterable[Candidate]:
    type_col = _type_column(table)
    value_cols = [i for i in range(len(table.header)) if i != type_col] or [0]
    for r, row in enumerate(table.rows, start=1):
        label = row[type_col] if type_col is not None and type_col < len(row) else None
        hash_table = normalize_label(label) is not None
        for col in value_cols:
            if col >= len(row) or not row[col]:
                continue
            value, note = _split_annotation(row[col])
            for token in _SPLIT.split(value):
                if not token:
                    continue
                c = classify(token, label if hash_table else None)
                if not hash_table and c.kind == "text":
                    continue
                if not hash_table and label and c.kind == "domain":
                    # Artifact tables ("DLL Binaries | Type") list file names; a
                    # domain-looking token beside a prose label is a file name.
                    c = Classification("text", token)
                yield Candidate(
                    kind=c.kind,
                    value=c.value,
                    provenance=Provenance(table.section, table.container, r),
                    algorithm=c.algorithm,
                    note=note,
                    label_conflict=c.label_conflict,
                )


def _candidates_from_lines(lines: Iterable[Line]) -> Iterable[Candidate]:
    for line in lines:
        text = line.text.strip()
        value, note = _split_annotation(text)
        if len(text) > 120 or " " in value:
            # Prose. IOC lists are one value per line; a sentence is not an IOC.
            continue
        c = classify(value)
        if c.is_observable:
            yield Candidate(c.kind, c.value, Provenance(line.section, line.container), c.algorithm, note, c.label_conflict)


def _attack_ids(page: Page) -> list[str]:
    seen: dict[str, None] = {}
    for table in page.tables():
        if "attack" not in (table.section + " " + table.caption).lower() and not any(h.strip().lower() == "id" for h in table.header):
            continue
        id_cols = [i for i, h in enumerate(table.header) if h.strip().lower() == "id"]
        for row in table.rows:
            for i in id_cols:
                if i < len(row) and _ATTACK_ID.match(row[i].strip()):
                    seen.setdefault(row[i].strip(), None)
    return list(seen)


def parse_advisory(html: str, url: str) -> ParseResult:
    page = reduce_html(html)
    meta = extract_meta(page, html, url)
    result = ParseResult(meta=meta)

    ioc_tables = [t for t in page.tables() if _is_ioc_section(t.section)]
    ioc_lines = [l for l in page.lines() if _is_ioc_section(l.section)]
    for table in ioc_tables:
        result.candidates.extend(_candidates_from_table(table))
    result.candidates.extend(_candidates_from_lines(ioc_lines))

    # Deduplicate observables on (kind, value, algorithm); keep first provenance.
    seen: set[tuple[str, str, Optional[str]]] = set()
    unique: list[Candidate] = []
    for c in result.candidates:
        key = (c.kind, c.value, c.algorithm)
        if key in seen:
            continue
        seen.add(key)
        unique.append(c)
    result.candidates = unique

    for c in unique:
        if c.label_conflict:
            result.warnings.append(
                f"{c.provenance.describe()}: value {c.value} labeled {c.label_conflict}, classified {c.algorithm}"
            )

    result.cves = sorted({m.group(0).upper() for m in _CVE.finditer(page.text())})
    result.attack_ids = _attack_ids(page)
    if not result.observables and not result.cves:
        result.warnings.append("no observables or CVEs found; is this a CISA advisory page?")
    return result
