"""Data carried between the parser and the emitter."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Optional


@dataclass(frozen=True)
class Provenance:
    """Where in the publication a candidate came from."""

    section: str          # nearest preceding H2 text, e.g. "Indicators of Compromise"
    container: str        # table caption, or "list" / "paragraph"
    row: Optional[int] = None

    def describe(self) -> str:
        where = f"section '{self.section}', {self.container}"
        return f"{where}, row {self.row}" if self.row is not None else where


@dataclass(frozen=True)
class Candidate:
    """One classified value with its context.

    ``kind``/``value``/``algorithm`` mirror :class:`dstix.classify.Classification`.
    ``note`` carries any annotation the publication attached in the same cell
    (e.g. "LummaC2.exe from November 2023") and ``label_conflict`` the
    publication's own type label when it disagreed with the value's shape.
    """

    kind: str
    value: str
    provenance: Provenance
    algorithm: Optional[str] = None
    note: Optional[str] = None
    label_conflict: Optional[str] = None

    @property
    def is_observable(self) -> bool:
        return self.kind not in ("text", "cve")


@dataclass(frozen=True)
class FileGroup:
    """Several hashes (and optionally a name) that the publication presents as
    one file: a table row with a filename and hash cells, or a vertical
    property table captioned with the filename. Emitted as one compound
    indicator, the way CISA's sidecars do."""

    hashes: tuple[tuple[str, str], ...]   # ((algorithm, hex), ...) in canonical order
    provenance: Provenance
    name: Optional[str] = None
    note: Optional[str] = None


@dataclass
class AdvisoryMeta:
    """Publication-level fields that every emitted object depends on."""

    alert_code: str                 # "AA25-141B"
    title: str
    url: str
    released: date                  # "Release Date"
    modified: date                  # latest "Version History" date, or released
    sidecar_urls: list[str] = field(default_factory=list)

    @property
    def created_ts(self) -> str:
        return _midnight(self.released)

    @property
    def modified_ts(self) -> str:
        return _midnight(self.modified)


def _midnight(d: date) -> str:
    """STIX 2.1 timestamp at 00:00:00.000Z for a calendar date."""
    return f"{d.isoformat()}T00:00:00.000Z"
