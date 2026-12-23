"""Deterministic STIX 2.1 identifiers.

Two ID spaces:

* SDOs, SROs and the bundle use UUIDv5 under a project namespace. STIX 2.1 §2.9
  says these SHOULD be UUIDv4; this module deviates on purpose so that re-runs
  over the same advisory yield the same IDs. stix2-validator reports the
  deviation as check 103, which the validation gate disables.
* SCOs use UUIDv5 under the namespace the spec itself mandates
  (``00abedb4-aa42-466c-9c01-fed23315a9b7``) over the canonical JSON of the
  object's ID-contributing properties, exactly as the spec describes.

Nothing here reads the clock, the environment, or random state.
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Mapping

PROJECT_URL = "https://github.com/Ewgna/deterministic_stix_extractor"

#: Default namespace for SDO/SRO IDs. Override per deployment via ``namespace_from``.
DEFAULT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, PROJECT_URL)

#: STIX 2.1 §2.9 namespace for SCO identifiers.
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")

#: ID-contributing properties per SCO type (STIX 2.1 §6, "ID Contributing Properties").
SCO_CONTRIBUTING_PROPERTIES: dict[str, tuple[str, ...]] = {
    "domain-name": ("value",),
    "email-addr": ("value",),
    "ipv4-addr": ("value",),
    "ipv6-addr": ("value",),
    "url": ("value",),
    "file": ("hashes", "name", "extensions", "parent_directory_ref"),
}


def namespace_from(urn_or_uuid: str) -> uuid.UUID:
    """Build a namespace UUID from either a UUID string or an arbitrary URN/URL.

    A valid UUID string is used as-is; anything else is hashed under
    ``NAMESPACE_URL`` so callers can pick a readable namespace such as
    ``urn:example:stix:v1``.
    """
    try:
        return uuid.UUID(urn_or_uuid)
    except ValueError:
        return uuid.uuid5(uuid.NAMESPACE_URL, urn_or_uuid)


def canonical_json(obj: Any) -> str:
    """Compact, key-sorted JSON used as the UUIDv5 name for SCO IDs."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sdo_id(stix_type: str, key: str, namespace: uuid.UUID = DEFAULT_NAMESPACE) -> str:
    """Return ``<type>--<uuid5>`` for an SDO/SRO/bundle given its canonical key.

    The UUID name is ``"<type>|<key>"`` so that the same key under two types
    (a CVE used for a vulnerability and a report, say) cannot collide.
    """
    if not stix_type or "--" in stix_type:
        raise ValueError(f"invalid STIX type: {stix_type!r}")
    return f"{stix_type}--{uuid.uuid5(namespace, f'{stix_type}|{key}')}"


def sco_id(stix_type: str, properties: Mapping[str, Any]) -> str:
    """Return the spec-defined deterministic ID for a STIX Cyber-observable Object.

    Only the type's ID-contributing properties that are present in
    ``properties`` participate, matching the behaviour of the reference
    ``stix2`` library. Raises for types this module does not know, rather
    than silently producing an ID the spec would consider non-deterministic.
    """
    try:
        contributing = SCO_CONTRIBUTING_PROPERTIES[stix_type]
    except KeyError as exc:
        raise ValueError(f"no ID-contributing properties registered for {stix_type!r}") from exc
    subset = {k: properties[k] for k in contributing if k in properties}
    if not subset:
        raise ValueError(f"{stix_type} needs at least one of {contributing} to derive an ID")
    return f"{stix_type}--{uuid.uuid5(SCO_NAMESPACE, canonical_json(subset))}"
