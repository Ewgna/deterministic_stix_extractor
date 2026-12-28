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

#: ATT&CK domains: collection name in index.json -> folder/file stem in the repo.
DOMAINS = {"enterprise": "enterprise-attack", "ics": "ics-attack", "mobile": "mobile-attack"}
COLLECTION_NAMES = {"enterprise": "Enterprise ATT&CK", "ics": "ICS ATT&CK", "mobile": "Mobile ATT&CK"}

_ICS_TECH = re.compile(r"^T08\d\d(?:\.\d{3})?$")
_ICS_TACTIC = re.compile(r"^TA01(?:0\d|1[01])$")          # TA0100..TA0111


def is_ics_id(ext_id: str) -> bool:
    """ICS ATT&CK ids are a disjoint block: techniques ``T0800``-``T0899``,
    tactics ``TA0100``-``TA0111``. Enterprise and Mobile share one technique
    number sequence (Mobile is ``T1398``-``T1670`` interleaved with Enterprise),
    so those two can only be told apart by lookup, Enterprise first."""
    return bool(_ICS_TECH.match(ext_id) or _ICS_TACTIC.match(ext_id))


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
    domain = collection["name"] if collection else "unknown"   # "Enterprise ATT&CK" / "ICS ATT&CK" / "Mobile ATT&CK"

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


def index_path(cache_dir: Path, version: str, domain: str = "enterprise") -> Path:
    return cache_dir / f"{DOMAINS[domain]}-{version}.index.json"


def cached_versions(cache_dir: Path, domain: str = "enterprise") -> list[str]:
    """Versions of one domain with an index in the cache, newest first (numeric order)."""
    stem = DOMAINS[domain]
    out = []
    for p in cache_dir.glob(f"{stem}-*.index.json"):
        out.append(p.name[len(stem) + 1:-len(".index.json")])
    return sorted(out, key=_version_key, reverse=True)


def _version_key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split(".") if x.isdigit())


def choose_version(cache_dir: Path, declared: Optional[str], domain: str = "enterprise") -> Optional[str]:
    """Best cached release of a domain for a declared version.

    ``"17"`` matches the newest cached ``17.x``; ``"17.1"`` matches exactly, else
    the newest cached ``17.x``; no match or no declaration falls back to the
    newest cached release. ``None`` when nothing of that domain is cached.
    """
    have = cached_versions(cache_dir, domain)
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
class DomainIndex:
    """One cached release of one ATT&CK domain."""

    domain: str
    version: str
    objects: dict[str, dict[str, Any]]          # external id -> object
    by_id: dict[str, str]                       # STIX id -> external id
    revoked_by: dict[str, str]                  # old STIX id -> replacement STIX id
    support: dict[str, dict[str, Any]]          # identity + marking objects

    @classmethod
    def load(cls, cache_dir: Path, version: str, domain: str) -> "DomainIndex":
        data = json.loads(index_path(cache_dir, version, domain).read_text(encoding="utf-8"))
        return cls(domain, data["attack_version"], data["objects"], data["by_id"], data["revoked_by"], data["support"])

    @property
    def label(self) -> str:
        return f"{COLLECTION_NAMES[self.domain]} v{self.version}"

    def resolve(self, ext_id: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        obj = self.objects.get(ext_id)
        if obj is None:
            return None, f"{ext_id} not in {self.label}"
        note = None
        seen = {obj["id"]}
        while obj.get("revoked") and obj["id"] in self.revoked_by:
            new_id = self.revoked_by[obj["id"]]
            new_ext = self.by_id.get(new_id)
            if new_ext is None or new_id in seen:
                break
            seen.add(new_id)
            note = f"{ext_id} revoked in {self.label}, replaced by {new_ext}"
            obj = self.objects[new_ext]
        if obj.get("x_mitre_deprecated"):
            note = (note + "; " if note else "") + f"{_external_id(obj)} is deprecated in {self.label}"
        return obj, note


@dataclass
class AttackIndex:
    """The cached ATT&CK releases chosen for one advisory, across domains.

    Each external id is resolved in the domain its id range implies
    (:func:`domain_for`); a domain with nothing cached yields ``(None, note)`` so
    the caller falls back to a stub. Lazily loads at most one release per domain.
    """

    cache_dir: Path
    declared: Optional[str] = None
    notes: list[str] = field(default_factory=list)
    _loaded: dict[str, Optional[DomainIndex]] = field(default_factory=dict)

    @classmethod
    def load(cls, cache_dir: Path, declared: Optional[str]) -> Optional["AttackIndex"]:
        """``None`` when the cache holds no Enterprise release at all."""
        if choose_version(cache_dir, declared, "enterprise") is None:
            return None
        return cls(cache_dir, declared)

    @property
    def version(self) -> str:
        """Enterprise release in use (kept for callers that report one version)."""
        return self._domain("enterprise").version  # type: ignore[union-attr]

    @property
    def exact_match(self) -> bool:
        v = choose_version(self.cache_dir, self.declared, "enterprise")
        return self.declared is None or v is None or v == self.declared or v.split(".")[0] == self.declared.split(".")[0]

    def _domain(self, domain: str) -> Optional[DomainIndex]:
        if domain not in self._loaded:
            version = choose_version(self.cache_dir, self.declared, domain)
            if version is None:
                self._loaded[domain] = None
                self.notes.append(f"no {COLLECTION_NAMES[domain]} release cached in {self.cache_dir}; run scripts/update_attack.py --domain {domain}")
            else:
                self._loaded[domain] = DomainIndex.load(self.cache_dir, version, domain)
                exact = self.declared is None or version == self.declared or version.split(".")[0] == self.declared.split(".")[0]
                if not exact:
                    self.notes.append(f"advisory declares ATT&CK v{self.declared}; using cached {COLLECTION_NAMES[domain]} v{version}")
        return self._loaded[domain]

    def resolve(self, ext_id: str) -> tuple[Optional[dict[str, Any]], Optional[str]]:
        """``(object, note)`` for an external id; follows ``revoked-by`` chains.

        ICS ids go to the ICS index. Any other id is looked up in Enterprise
        first, then Mobile when a Mobile release is cached (the Mobile index is
        only opened for ids Enterprise does not know). The returned object is the
        canonical ATT&CK object, verbatim. ``note`` explains a substitution
        ("T1234 revoked, replaced by T5678") or a deprecation; ``(None, note)``
        when the id is unknown everywhere or its domain is not cached.
        """
        if is_ics_id(ext_id):
            idx = self._domain("ics")
            if idx is None:
                return None, f"{ext_id} is an ICS ATT&CK id and no ICS release is cached"
            return idx.resolve(ext_id)
        ent = self._domain("enterprise")
        if ent is not None and ext_id in ent.objects:
            return ent.resolve(ext_id)
        if choose_version(self.cache_dir, self.declared, "mobile") is not None:
            mob = self._domain("mobile")
            if mob is not None and ext_id in mob.objects:
                return mob.resolve(ext_id)
        label = ent.label if ent is not None else "the cached Enterprise release"
        return None, f"{ext_id} not in {label}"

    def support_objects(self) -> Iterable[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for idx in self._loaded.values():
            if idx is not None:
                seen.update(idx.support)
        return seen.values()
