"""deterministic_stix_extractor: public CISA/JCDC publications -> STIX 2.1 with stable IDs."""

from __future__ import annotations

import uuid
from typing import Any

from . import emit
from .ids import DEFAULT_NAMESPACE
from .parse import ParseResult, parse_advisory

__version__ = "0.1.0.dev0"
__all__ = ["__version__", "build_bundle", "extract", "parse_advisory"]


def build_bundle(result: ParseResult, namespace: uuid.UUID = DEFAULT_NAMESPACE, tlp_clear: bool = False) -> dict[str, Any]:
    """Assemble the Phase 1 object set: indicators, vulnerabilities, one report."""
    meta = result.meta
    objects: list[dict[str, Any]] = [emit.indicator(c, meta, namespace) for c in result.observables]
    objects.extend(emit.vulnerability(cve, meta, namespace) for cve in result.cves)
    if objects:
        objects.append(emit.report(meta, (o["id"] for o in objects), namespace))
    return emit.bundle(objects, meta, namespace, tlp_clear=tlp_clear)


def extract(html: str, url: str, namespace: uuid.UUID = DEFAULT_NAMESPACE, tlp_clear: bool = False) -> tuple[dict[str, Any], ParseResult]:
    """Parse an advisory page and return ``(bundle, parse_result)``."""
    result = parse_advisory(html, url)
    return build_bundle(result, namespace, tlp_clear), result
