"""Classify a text token as an observable by its *shape*.

The label a publication attaches to a value ("Type: TLSH") is advisory input,
not truth: CISA has published a 40-hex-character value labeled TLSH that its own
STIX sidecar encodes as SHA-1. Shape wins; the label is returned alongside so
the caller can record the disagreement.

Order of evaluation is fixed (see SPEC §5.2) and the first match wins.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional

from .data.tlds import AMBIGUOUS_TLDS, TLDS
from .refang import is_defanged, refang

# --- hash shapes -----------------------------------------------------------

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HEX_LEN_TO_ALGO = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
_TLSH = re.compile(r"^(?:T1)?[0-9a-fA-F]{70}$")
_SSDEEP = re.compile(r"^\d+:[A-Za-z0-9/+]+:[A-Za-z0-9/+]+$")

#: Labels a publication might use, mapped onto hash-algorithm-ov values.
_LABEL_TO_ALGO = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha-1": "SHA-1",
    "sha256": "SHA-256",
    "sha-256": "SHA-256",
    "sha512": "SHA-512",
    "sha-512": "SHA-512",
    "sha3-256": "SHA3-256",
    "sha3256": "SHA3-256",
    "sha3-512": "SHA3-512",
    "sha3512": "SHA3-512",
    "ssdeep": "SSDEEP",
    "tlsh": "TLSH",
}

# --- network shapes --------------------------------------------------------

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
# DNS labels: letters, digits, hyphen; a leading underscore is allowed for
# service-record style names (``_msdcs.example.com``), which CISA does publish.
_LABEL = re.compile(r"^_?(?!-)[a-z0-9-]{1,63}(?<!-)$")
_EMAIL = re.compile(r"^([^@\s]+)@([^@\s]+)$")
_URL = re.compile(r"^(https?|ftp)://([^/?#\s]+)(?:[/?#]\S*)?$", re.I)


@dataclass(frozen=True)
class Classification:
    """Result of :func:`classify`.

    ``kind`` is one of ``cve``, ``hash``, ``ipv4``, ``ipv6``, ``email``, ``url``,
    ``domain``, ``text``. ``value`` is the canonical form to emit (refanged,
    case-normalized where the kind calls for it). ``algorithm`` is set for
    hashes. ``label_conflict`` names the publication's label when it disagrees
    with the shape-derived algorithm.
    """

    kind: str
    value: str
    algorithm: Optional[str] = None
    label_conflict: Optional[str] = None

    @property
    def is_observable(self) -> bool:
        return self.kind not in ("text", "cve")


def normalize_label(label: Optional[str]) -> Optional[str]:
    """Map a free-text algorithm label onto hash-algorithm-ov, or ``None``."""
    if not label:
        return None
    return _LABEL_TO_ALGO.get(label.strip().lower().replace(" ", ""))


def is_domain(token: str, defanged: bool = False) -> bool:
    """Hostname test against the IANA root zone.

    Lowercase input expected. The TLD must exist in the vendored IANA list
    (:mod:`dstix.data.tlds`), which is what separates ``evil.top`` from
    ``error.jsp`` without an ever-growing extension blocklist. TLDs that double
    as common file extensions (``.py``, ``.zip``, ``.sh`` …) are accepted only
    when the token was defanged or has three or more labels, since a bare
    ``bbscan.py`` in an IOC table is a script name far more often than a
    Paraguayan host.
    """
    token = token.rstrip(".")
    if "." not in token or len(token) > 253:
        return False
    labels = token.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return False
    tld = labels[-1]
    if tld in AMBIGUOUS_TLDS and not defanged and len(labels) < 3:
        return False
    if tld in TLDS:
        return True
    # A defanged token with hostname structure is an indicator by authorial
    # intent even when the TLD is bogus or typo'd (``trust[.]feeee``).
    return defanged and tld.isalpha() and len(tld) >= 2


def _ip_kind(token: str) -> Optional[tuple[str, str]]:
    """Return ``(kind, canonical)`` for an IP address or CIDR block, else ``None``."""
    try:
        if "/" in token:
            net = ipaddress.ip_network(token, strict=False)
            return (f"ipv{net.version}", str(net))
        addr = ipaddress.ip_address(token)
        return (f"ipv{addr.version}", str(addr))
    except ValueError:
        return None


def classify(token: str, label: Optional[str] = None) -> Classification:
    """Classify one whitespace-free token.

    ``label`` is the publication's own type label for the value, if any; it is
    consulted only to disambiguate SHA3 from SHA-2 and to detect conflicts.
    """
    stripped = token.strip()
    defanged = is_defanged(stripped)
    raw = refang(stripped).strip().strip(",;")
    labeled = normalize_label(label)

    # 1. CVE
    if _CVE.match(raw):
        return Classification("cve", raw.upper())

    # 2. Fixed-length hex hashes (SHA3 shares lengths with SHA-2; label decides).
    if _HEX.match(raw) and len(raw) in _HEX_LEN_TO_ALGO:
        algo = _HEX_LEN_TO_ALGO[len(raw)]
        if labeled in ("SHA3-256", "SHA3-512") and labeled[-3:] == algo[-3:]:
            algo = labeled
        conflict = label if labeled and labeled != algo else None
        return Classification("hash", raw.lower(), algo, conflict)

    # 3. TLSH, 4. SSDEEP
    if _TLSH.match(raw):
        conflict = label if labeled and labeled != "TLSH" else None
        return Classification("hash", raw.upper() if raw[:2].upper() == "T1" else raw.lower(), "TLSH", conflict)
    if _SSDEEP.match(raw):
        conflict = label if labeled and labeled != "SSDEEP" else None
        return Classification("hash", raw, "SSDEEP", conflict)

    # 5. IP / CIDR
    ip = _ip_kind(raw)
    if ip:
        return Classification(ip[0], ip[1])

    # 6. Email
    m = _EMAIL.match(raw)
    if m and is_domain(m.group(2).lower(), defanged):
        return Classification("email", f"{m.group(1)}@{m.group(2).lower()}")

    # 7. URL
    m = _URL.match(raw)
    if m:
        scheme, host = m.group(1).lower(), m.group(2)
        hostname = host.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]").lower()
        if is_domain(hostname, defanged) or _ip_kind(hostname):
            rest = raw[m.end(2):]
            return Classification("url", f"{scheme}://{host.lower()}{rest}")

    # 8. Domain
    if is_domain(raw.lower(), defanged):
        return Classification("domain", raw.lower().rstrip("."))

    # 9. Unclassified
    return Classification("text", raw)
