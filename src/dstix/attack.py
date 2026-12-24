"""MITRE ATT&CK dataset: version-pinned lookup of canonical technique objects.

Source: https://github.com/mitre-attack/attack-stix-data (STIX 2.1). A release
of Enterprise ATT&CK is ~45 MB and 22,000+ objects; ``scripts/update_attack.py``
downloads a release and writes a slim *index* holding only what extraction
needs: ``attack-pattern`` and ``x-mitre-tactic`` objects keyed by external id,
the MITRE identity and marking they reference, and the ``revoked-by`` map.
Nothing is fetched implicitly; ``--attack`` reads the cache and says what is
missing.

Why pin: advisories name the framework version they were mapped against
("MITRE ATT&CK Matrix for Enterprise framework, version 17"). Technique ids are
revoked and merged between releases, so resolving against the declared version
yields the object the advisory meant; the newest cached release is the fallback.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

ATTACK_STIX_DATA = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master"
ATTACK_INDEX_URL = f"{ATTACK_STIX_DATA}/index.json"
DEFAULT_CACHE_DIR = Path.home() / ".cache" / "dstix" / "attack"
INDEX_FORMAT = 1

#: Version statements in advisory text or ATT&CK links, in preference order.
_VERSION_IN_TEXT = re.compile(r"ATT&CK[^.\n]{0,120}?\bversion\s+(\d+(?:\.\d+)?)", re.I)
_VERSION_IN_LINK = re.compile(r"attack\.mitre\.org/versions/v(\d+(?:\.\d+)?)/", re.I)


def declared_version(html: str, text: str) -> Optional[str]:
    """``"17"`` / ``"17.1"`` when the advisory states the ATT&CK version it used, else ``None``.

    Checks the visible text first ("framework, version 17"), then the version
    segment of ATT&CK links (``/versions/v17/techniques/...``).
    """
    m = _VERSION_IN_TEXT.search(text)
    if m:
        return m.group(1)
    m = _VERSION_IN_LINK.search(html)
    return m.group(1) if m else None


def _external_id(obj: dict[str, Any]) -> Optional[str]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref["external_id"]
    return None


def build_index(bundle: dict[str, Any]) -> dict[str, Any]:
    """Reduce a full ATT&CK release bundle to the slim index this module reads."""
    objs = bundle["objects"]
    by_id = {o["id"]: o for o in objs}
    collection = next((o for o in objs if o["type"] == "x-mitre-collection"), None)
    version = collection["x_mitre_version"] if collection else "unknown"
    domain = collection["name"] if collection else "unknown"

    keep: dict[str, dict[str, Any]] = {}
    for o in objs:
        if o["type"] in ("attack-pattern", "x-mitre-tactic"):
            ext = _external_id(o)
            if ext:
                keep[ext] = o
    revoked_by = {
        r["source_ref"]: r["target_ref"]
        for r in objs
        if r["type"] == "relationship" and r.get("relationship_type") == "revoked-by" and r["source_ref"] in by_id
    }
    support_ids: set[str] = set()
    for o in keep.values():
        if o.get("created_by_ref"):
            support_ids.add(o["created_by_ref"])
        support_ids.update(o.get("object_marking_refs", []))
    support = {i: by_id[i] for i in support_ids if i in by_id}
    return {
        "format": INDEX_FORMAT,
        "attack_version": version,
        "domain": domain,
        "objects": keep,
        "by_id": {o["id"]: ext for ext, o in keep.items()},
        "revoked_by": revoked_by,
        "support": support,
    }


def index_path(cache_dir: Path, version: str) -> Path:
    return cache_dir / f"enterprise-attack-{version}.index.json"


def cached_versions(cache_dir: Path) -> list[str]:
    """Versions with an index in the cache, newest first (numeric order)."""
    out = []
    for p in cache_dir.glob("enterprise-attack-*.index.json"):
        v = p.name[len("enterprise-attack-"):-len(".index.json")]
        out.append(v)
    return sorted(out, key=_version_key, reverse=True)


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".") if x.isdigit())


def choose_version(cache_dir: Path, declared: Optional[str]) -> Optional[str]:
    """Best cached release for a declared version.

    ``"17"`` matches the newest cached ``17.x``; ``"17.1"`` matches exactly, else
    the newest cached ``17.x``; no match or no declaration falls back to the
    newest cached release. ``None`` when the cache is empty.
    """
    have = cached_versions(cache_dir)
    if not have:
        return None
    if declared:
        major = declared.split(".")[0]
        if declared in have:
            return declared
        same_major = [v for v in have if v.split(".")[0] == major]
        if same_major:
            return same_major[0]
    return have[0]


@dataclass
class AttackIndex:
    version: str
    objects: dict[str, dict[str, Any]]          # external id -> object
    by_id: dict[str, str]                       # STIX id -> external id
    revoked_by: dict[str, str]                  # old STIX id -> replacement STIX id
    support: dict[str, dict[str, Any]]          # identity + marking objects
    exact_match: bool = True                    # False when a fallback release was used
    declared: Optional[str] = None
    notes: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, cache_dir: Path, declared: Optional[str]) -> Optional["AttackIndex"]:
        version = choose_version(cache_dir, declared)
        if version is None:
            return None
        data = json.loads(index_path(cache_dir, version).read_text(encoding="utf-8"))
        exact = declared is None or version == declared or version.split(".")[0] == declared.split(".")[0]
        idx = cls(data["attack_version"], data["objects"], data["by_id"], data["revoked_by"], data["support"], exact, declared)
        if declared and not exact:
            idx.notes.append(f"advisory declares ATT&CK v{declared}; using cached v{version}")
        return idx

    def resolve(self, ext_id: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        """``(object, note)`` for an external id; follows ``revoked-by`` chains.

        The returned object is the canonical ATT&CK object, verbatim. ``note``
        explains a substitution ("T1234 revoked, replaced by T5678") or a
        deprecation; ``(None, note)`` when the id is unknown in this release.
        """
        obj = self.objects.get(ext_id)
        if obj is None:
            return None, f"{ext_id} not in ATT&CK v{self.version}"
        note = None
        seen = {obj["id"]}
        while obj.get("revoked") and obj["id"] in self.revoked_by:
            new_id = self.revoked_by[obj["id"]]
            new_ext = self.by_id.get(new_id)
            if new_ext is None or new_id in seen:
                break
            seen.add(new_id)
            note = f"{ext_id} revoked in ATT&CK v{self.version}, replaced by {new_ext}"
            obj = self.objects[new_ext]
        if obj.get("x_mitre_deprecated"):
            note = (note + "; " if note else "") + f"{_external_id(obj)} is deprecated in ATT&CK v{self.version}"
        return obj, note

    def support_objects(self) -> Iterable[dict[str, Any]]:
        return self.support.values()
