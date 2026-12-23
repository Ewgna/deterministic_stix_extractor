"""deterministic_stix_extractor: public CISA/JCDC publications -> STIX 2.1 with stable IDs."""

from __future__ import annotations

import uuid
from typing import Any, Optional

from . import emit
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
) -> dict[str, Any]:
    """Assemble the bundle: indicators (single and file groups), vulnerabilities,
    attack-patterns, the advisory subject with advisory-level relationships, one report.

    ``id_scope`` is ``"advisory"`` (default) or ``"global"``; see :data:`dstix.emit.ID_SCOPES`.
    ``kev`` is the CISA KEV catalog keyed by CVE id (see :func:`dstix.kev.load_kev`).
    """
    meta = result.meta
    indicators = [emit.indicator(c, meta, namespace, id_scope) for c in result.observables]
    indicators += [emit.file_indicator(g, meta, namespace, id_scope) for g in result.files]
    vulns = [emit.vulnerability(cve, meta, namespace, id_scope) for cve in result.cves]
    for v in vulns:
        if kev and v["name"] in kev:
            emit.annotate_kev(v, kev[v["name"]])
    patterns = [emit.attack_pattern(ext, title, meta, namespace) for ext, title in result.attack.items()]
    objects: list[dict[str, Any]] = [*indicators, *vulns, *patterns]

    subj = subject_from_title(meta.title)
    if subj:
        subject = emit.subject_object(subj, meta, namespace, id_scope)
        objects.append(subject)
        sid = subject["id"]
        objects += [emit.relationship("indicates", i["id"], sid, meta, namespace) for i in indicators]
        objects += [emit.relationship("uses", sid, ap["id"], meta, namespace) for ap in patterns]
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
) -> tuple[dict[str, Any], ParseResult]:
    """Parse an advisory page and return ``(bundle, parse_result)``."""
    result = parse_advisory(html, url)
    return build_bundle(result, namespace, tlp_clear, id_scope, kev), result
