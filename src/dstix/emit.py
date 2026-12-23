"""Turn candidates into STIX 2.1 objects and a canonical, byte-stable bundle.

Hand-rolled on purpose (see SPEC §3). Correctness is enforced externally by
``stix2_validator --strict --disable 103``; every shape emitted here has been
run through that gate. If you add an object type or property, add a fixture
that exercises it and re-run the gate.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Iterable

from .ids import DEFAULT_NAMESPACE, sdo_id
from .model import AdvisoryMeta, Candidate

SPEC_VERSION = "2.1"

#: stix2-validator best-practice checks this project deliberately does not meet,
#: passed as ``--disable`` under ``--strict``. Keep this list short and justified:
#:   103 uuid-check: SDO ids SHOULD be UUIDv4; ours are UUIDv5 by design (SPEC §4).
#:   302 external-reference hashes: a URL SHOULD come with hashes; ours point at
#:       live advisory pages whose content changes, so a hash would be wrong by design.
VALIDATOR_DISABLED_CHECKS = ("103", "302")
VALIDATOR_DISABLED = ",".join(VALIDATOR_DISABLED_CHECKS)

#: How indicator/vulnerability IDs are scoped (SPEC §4.2).
#:   "advisory": uuid5 over "<alert code>|<key>". Same value in two advisories
#:               gives two objects, each self-contained with its own provenance.
#:               Default; built for script consumers.
#:   "global":   uuid5 over "<key>". Same value anywhere gives one object; the
#:               per-advisory ``report.object_refs`` carries membership. This is
#:               the idiomatic STIX model and what CISA's own sidecars do, and it
#:               is what a TIP (OpenCTI, MISP) expects. Later advisories overwrite
#:               ``created``/``modified``/``external_references`` on ingest.
ID_SCOPES = ("advisory", "global")

#: TLP:CLEAR per the OASIS CTI TC "TLP 2.0" extension (cti-stix-common-objects,
#: extension-definition-specifications/tlp-2.0/examples/tlp-clear.json). Fixed ID;
#: emitted verbatim. STIX 2.1 §7.2.1.4 itself only predefines TLP 1.0 (WHITE..RED).
TLP_CLEAR = {
    "type": "marking-definition",
    "spec_version": "2.1",
    "id": "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    "created": "2022-10-01T00:00:00.000Z",
    "name": "TLP:CLEAR",
    "extensions": {
        "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d": {
            "extension_type": "property-extension",
            "tlp_2_0": "clear",
        }
    },
}

_PATTERN_PATH = {
    "domain": "domain-name:value",
    "ipv4": "ipv4-addr:value",
    "ipv6": "ipv6-addr:value",
    "url": "url:value",
    "email": "email-addr:value",
}


def pattern_literal(value: str) -> str:
    """Quote a STIX pattern string constant (§9.3: backslash and quote escaped)."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def pattern_for(c: Candidate) -> str:
    """STIX pattern for an observable candidate. Raises for non-observables."""
    if c.kind == "hash":
        if not c.algorithm:
            raise ValueError(f"hash candidate without algorithm: {c.value}")
        return f"[file:hashes.'{c.algorithm}' = {pattern_literal(c.value)}]"
    try:
        path = _PATTERN_PATH[c.kind]
    except KeyError as exc:
        raise ValueError(f"no pattern template for kind {c.kind!r}") from exc
    return f"[{path} = {pattern_literal(c.value)}]"


def _external_reference(meta: AdvisoryMeta) -> dict[str, str]:
    return {"source_name": "cisa", "external_id": meta.alert_code, "url": meta.url}


def _description(meta: AdvisoryMeta, c: Candidate) -> str:
    parts = [f"From {meta.alert_code}, {c.provenance.describe()}."]
    if c.note:
        parts.append(f"Annotation: {c.note}.")
    if c.label_conflict:
        parts.append(f"Publication labeled this {c.label_conflict}; algorithm assigned by value shape.")
    return " ".join(parts)


def _scoped_key(key: str, meta: AdvisoryMeta, id_scope: str) -> str:
    if id_scope not in ID_SCOPES:
        raise ValueError(f"id_scope must be one of {ID_SCOPES}, got {id_scope!r}")
    return key if id_scope == "global" else f"{meta.alert_code}|{key}"


def indicator(
    c: Candidate,
    meta: AdvisoryMeta,
    namespace: uuid.UUID = DEFAULT_NAMESPACE,
    id_scope: str = "advisory",
) -> dict[str, Any]:
    """One indicator per observable. See :data:`ID_SCOPES` for how the ID is keyed."""
    pattern = pattern_for(c)
    label = f"{c.algorithm}" if c.kind == "hash" else c.kind
    return {
        "type": "indicator",
        "spec_version": SPEC_VERSION,
        "id": sdo_id("indicator", _scoped_key(pattern, meta, id_scope), namespace),
        "created": meta.created_ts,
        "modified": meta.modified_ts,
        "name": f"{label}: {c.value}",
        "description": _description(meta, c),
        "indicator_types": ["malicious-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "pattern_version": SPEC_VERSION,
        "valid_from": meta.created_ts,
        "external_references": [_external_reference(meta)],
    }


def vulnerability(
    cve: str,
    meta: AdvisoryMeta,
    namespace: uuid.UUID = DEFAULT_NAMESPACE,
    id_scope: str = "advisory",
) -> dict[str, Any]:
    cve = cve.upper()
    return {
        "type": "vulnerability",
        "spec_version": SPEC_VERSION,
        "id": sdo_id("vulnerability", _scoped_key(cve, meta, id_scope), namespace),
        "created": meta.created_ts,
        "modified": meta.modified_ts,
        "name": cve,
        "description": f"Referenced in {meta.alert_code}.",
        "external_references": [
            {"source_name": "cve", "external_id": cve, "url": f"https://www.cve.org/CVERecord?id={cve}"},
            _external_reference(meta),
        ],
    }


def report(meta: AdvisoryMeta, object_refs: Iterable[str], namespace: uuid.UUID = DEFAULT_NAMESPACE) -> dict[str, Any]:
    refs = sorted(set(object_refs))
    if not refs:
        raise ValueError("a report must reference at least one object (STIX 2.1 object_refs is required)")
    return {
        "type": "report",
        "spec_version": SPEC_VERSION,
        "id": sdo_id("report", meta.alert_code, namespace),
        "created": meta.created_ts,
        "modified": meta.modified_ts,
        "name": f"{meta.alert_code} {meta.title}".strip(),
        "description": f"Candidate objects extracted from {meta.url}.",
        "report_types": ["threat-report"],
        "published": meta.created_ts,
        "object_refs": refs,
        "external_references": [_external_reference(meta)],
    }


def bundle(
    objects: Iterable[dict[str, Any]],
    meta: AdvisoryMeta,
    namespace: uuid.UUID = DEFAULT_NAMESPACE,
    tlp_clear: bool = False,
) -> dict[str, Any]:
    """Assemble a bundle with deterministic ID and ordering.

    With ``tlp_clear`` the predefined TLP:CLEAR marking is appended and every
    other object gets ``object_marking_refs`` pointing at it.
    """
    objs = [dict(o) for o in objects]
    if tlp_clear:
        for o in objs:
            o["object_marking_refs"] = [TLP_CLEAR["id"]]
        objs.append(dict(TLP_CLEAR))
    objs.sort(key=lambda o: (o["type"], o["id"]))
    return {
        "type": "bundle",
        "id": sdo_id("bundle", f"{meta.alert_code}|{meta.modified_ts}", namespace),
        "objects": objs,
    }


def dumps(bundle_obj: dict[str, Any]) -> str:
    """Canonical serialization: sorted keys, two-space indent, trailing newline."""
    return json.dumps(bundle_obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
