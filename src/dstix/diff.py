"""Compare our indicators against a CISA sidecar bundle (SPEC §6).

Only indicator patterns are compared. Everything else in a CISA sidecar is
platform state (dangling identities, unrelated threat actors, ACS markings)
rather than advisory content.

A pattern is reduced to a *comparison set* of ``(object_path, value)`` pairs,
so CISA's compound ``[(file:hashes.'SHA-1' = … OR file:hashes.MD5 = …) AND
file:name = …]`` and our three single-hash indicators compare equal on the
hashes and differ only by the ``file:name`` pair.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Iterable

Pair = tuple[str, str]

# object-path = 'string'   (handles quoted hash keys and escaped quotes in values)
_COMPARISON = re.compile(
    r"""(?P<path>[a-z0-9-]+:[A-Za-z0-9_.'\-]+)\s*(?:=|!=|LIKE|MATCHES|IN)\s*'(?P<value>(?:[^'\\]|\\.)*)'"""
)
_HASH_PATH = re.compile(r"^(file:hashes)\.'?([A-Za-z0-9-]+)'?$")
_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?$")
_BARE_URL = re.compile(r"^(?:[a-z][a-z0-9+.-]*://)?([^/?#:\s]+)(?::\d+)?/?$", re.I)


def _canonical_path(path: str) -> str:
    m = _HASH_PATH.match(path)
    return f"{m.group(1)}.{m.group(2).upper()}" if m else path


def comparison_set(pattern: str) -> frozenset[Pair]:
    """``(path, value)`` pairs in a STIX pattern, normalized for comparison.

    Hash paths lose their quotes and are uppercased (``hashes.'SHA-1'`` ==
    ``hashes.SHA-1``); hash values and host-like values are lowercased; escaped
    quotes and backslashes in values are unescaped.
    """
    pairs: set[Pair] = set()
    for m in _COMPARISON.finditer(pattern):
        path = _canonical_path(m.group("path"))
        value = m.group("value").replace("\\'", "'").replace("\\\\", "\\")
        if path == "url:value":
            # CISA sidecars put bare hostnames under url:value, and a "Domain"
            # column can hold ``https://3proxy[.]ru``. Compare a URL with no
            # path as its host, so representation differences are not misses.
            m2 = _BARE_URL.match(value)
            if m2:
                value = m2.group(1)
                path = "ipv4-addr:value" if _IPV4.match(value) else "domain-name:value"
        hex_hash = path.startswith("file:hashes.") and not path.endswith(".SSDEEP")
        host_like = path.endswith(":value") and not path.startswith("url:")
        if hex_hash or host_like:
            value = value.lower()
        if path == "file:name":
            value = value.strip()  # CISA has 'j.exe ' with a trailing space
        pairs.add((path, value))
    return frozenset(pairs)


def indicator_patterns(bundle_obj: dict[str, Any]) -> list[str]:
    return [o["pattern"] for o in bundle_obj.get("objects", []) if o.get("type") == "indicator" and o.get("pattern")]


@dataclass
class DiffResult:
    ours: int
    theirs: int
    shared: set[Pair] = field(default_factory=set)
    misses: set[Pair] = field(default_factory=set)   # only in ground truth
    extras: set[Pair] = field(default_factory=set)   # only in ours

    @property
    def recall(self) -> float:
        denom = len(self.shared) + len(self.misses)
        return len(self.shared) / denom if denom else 1.0

    @property
    def precision(self) -> float:
        denom = len(self.shared) + len(self.extras)
        return len(self.shared) / denom if denom else 1.0

    def restricted(self, exclude_paths: tuple[str, ...] = ("file:name",)) -> "DiffResult":
        """The same comparison with some object paths left out (default: file:name,
        which CISA emits inconsistently and which is scored separately)."""
        keep = lambda ps: {p for p in ps if p[0] not in exclude_paths}  # noqa: E731
        return DiffResult(self.ours, self.theirs, keep(self.shared), keep(self.misses), keep(self.extras))

    def grouped(self, pairs: Iterable[Pair]) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        for path, value in sorted(pairs):
            out[path].append(value)
        return dict(out)

    def to_json(self) -> dict[str, Any]:
        core = self.restricted()
        return {
            "ours": self.ours,
            "theirs": self.theirs,
            "shared": len(self.shared),
            "recall": round(self.recall, 4),
            "precision": round(self.precision, 4),
            "core_recall": round(core.recall, 4),
            "core_precision": round(core.precision, 4),
            "misses": self.grouped(self.misses),
            "extras": self.grouped(self.extras),
        }

    def render(self) -> str:
        core = self.restricted()
        lines = [
            f"indicators: ours={self.ours} theirs={self.theirs}",
            f"pairs: shared={len(self.shared)} misses={len(self.misses)} extras={len(self.extras)}",
            f"recall={self.recall:.3f} precision={self.precision:.3f}  (excluding file:name: recall={core.recall:.3f} precision={core.precision:.3f})",
        ]
        for title, pairs in (("MISSES (in ground truth, not ours)", self.misses), ("EXTRAS (ours, not in ground truth)", self.extras)):
            if pairs:
                lines.append(title)
                for path, values in self.grouped(pairs).items():
                    lines.append(f"  {path}: {len(values)}")
                    lines.extend(f"    {v}" for v in values[:20])
                    if len(values) > 20:
                        lines.append(f"    … {len(values) - 20} more")
        return "\n".join(lines)


def diff_bundles(ours: dict[str, Any], theirs: dict[str, Any]) -> DiffResult:
    our_patterns = indicator_patterns(ours)
    their_patterns = indicator_patterns(theirs)
    our_pairs = set().union(*map(comparison_set, our_patterns)) if our_patterns else set()
    their_pairs = set().union(*map(comparison_set, their_patterns)) if their_patterns else set()
    return DiffResult(
        ours=len(our_patterns),
        theirs=len(their_patterns),
        shared=our_pairs & their_pairs,
        misses=their_pairs - our_pairs,
        extras=our_pairs - their_pairs,
    )


def load_bundle(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)
