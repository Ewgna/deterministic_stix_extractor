"""deterministic_stix_extractor: public CISA/JCDC publications -> STIX 2.1 with stable IDs."""

from __future__ import annotations

import copy
import uuid
from pathlib import Path
from typing import Any, Optional

from . import emit
from .attack import AttackIndex
from .ids import DEFAULT_NAMESPACE
from .parse import ParseResult, parse_advisory
from .subject import subject_from_title

__version__ = "0.2.0.dev0"
__all__ = ["__version__", "build_bundle", "extract", "parse_advisory"]


def build_bundle(
    result: ParseResult,
    namespace: uuid.UUID = DEFAULT_NAMESPACE,
    tlp_clear: bool = False,
    id_scope: str = "advisory",
    kev: Optional[dict[str, dict[str, Any]]] = None,
    attack: Optional[AttackIndex] = None,
) -> dict[str, Any]:
    """Assemble the bundle: indicators (single and file groups), vulnerabilities,
    attack-patterns, the advisory subject with advisory-level relationships, one report.

    ``id_scope`` is ``"advisory"`` (default) or ``"global"``; see :data:`dstix.emit.ID_SCOPES`.
    ``kev`` is the CISA KEV catalog keyed by CVE id (see :func:`dstix.kev.load_kev`).
    ``attack`` is a cached ATT&CK release (see :mod:`dstix.attack`); with it, the
    canonical ATT&CK objects are emitted verbatim (same ids as a TIP already has)
    instead of our own ``attack-pattern`` stubs, revoked ids follow ``revoked-by``,
    and tactics become ``x-mitre-tactic`` objects with no ``uses`` edge.
    """
    meta = result.meta
    indicators = [emit.indicator(c, meta, namespace, id_scope) for c in result.observables]
    indicators += [emit.file_indicator(g, meta, namespace, id_scope) for g in result.files]
    vulns = [emit.vulnerability(cve, meta, namespace, id_scope) for cve in result.cves]
    for v in vulns:
        if kev and v["name"] in kev:
            emit.annotate_kev(v, kev[v["name"]])

    techniques: list[dict[str, Any]] = []   # objects that get a `uses` edge
    tactics: list[dict[str, Any]] = []
    support: list[dict[str, Any]] = []
    if attack is None:
        techniques = [emit.attack_pattern(ext, title, meta, namespace) for ext, title in result.attack.items()]
    else:
        seen_ids: set[str] = set()
        for ext, title in result.attack.items():
            obj, note = attack.resolve(ext)
            if note:
                result.warnings.append(f"ATT&CK: {note}")
            if obj is None:
                obj = emit.attack_pattern(ext, title, meta, namespace)
            if obj["id"] in seen_ids:
                continue
            seen_ids.add(obj["id"])
            (tactics if obj["type"] == "x-mitre-tactic" else techniques).append(copy.deepcopy(obj))
        if seen_ids:
            support = [copy.deepcopy(o) for o in attack.support_objects()]
        for n in attack.notes:
            result.warnings.append(f"ATT&CK: {n}")
    objects: list[dict[str, Any]] = [*indicators, *vulns, *techniques, *tactics, *support]

    subj = subject_from_title(meta.title)
    if subj:
        subject = emit.subject_object(subj, meta, namespace, id_scope)
        objects.append(subject)
        sid = subject["id"]
        objects += [emit.relationship("indicates", i["id"], sid, meta, namespace) for i in indicators]
        objects += [emit.relationship("uses", sid, ap["id"], meta, namespace) for ap in techniques if ap["type"] == "attack-pattern"]
        vuln_rel = "exploits" if subj.kind == "malware" else "targets"
        objects += [emit.relationship(vuln_rel, sid, v["id"], meta, namespace) for v in vulns]

    if objects:
        objects.append(emit.report(meta, (o["id"] for o in objects), namespace))
    return emit.bundle(objects, meta, namespace, tlp_clear=tlp_clear)


def extract(
    html: str,
    url: str,
    namespace: uuid.UUID = DEFAULT_NAMESPACE,
    tlp_clear: bool = False,
    id_scope: str = "advisory",
    kev: Optional[dict[str, dict[str, Any]]] = None,
    attack_cache: Optional[Path] = None,
) -> tuple[dict[str, Any], ParseResult]:
    """Parse an advisory page and return ``(bundle, parse_result)``.

    ``attack_cache`` is the directory ``scripts/update_attack.py`` wrote; the
    release matching the advisory's declared ATT&CK version is used, else the
    newest cached one, and a warning is recorded if none is cached.
    """
    result = parse_advisory(html, url)
    attack = None
    if attack_cache is not None:
        attack = AttackIndex.load(attack_cache, result.attack_version)
        if attack is None:
            result.warnings.append(f"ATT&CK: no release cached in {attack_cache}; run scripts/update_attack.py")
    return build_bundle(result, namespace, tlp_clear, id_scope, kev, attack), result
