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

from .refang import refang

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
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^[a-z]{2,63}$")
_EMAIL = re.compile(r"^([^@\s]+)@([^@\s]+)$")
_URL = re.compile(r"^(https?|ftp)://([^/?#\s]+)(?:[/?#]\S*)?$", re.I)

#: Tokens that look like domains but are file names in practice.
_FILE_EXTENSIONS = frozenset(
    {
        "bat", "bin", "cmd", "dll", "doc", "docx", "exe", "hta", "iso", "jar",
        "js", "lnk", "log", "msi", "pdf", "ps1", "py", "rar", "scr", "sh",
        "sys", "tmp", "txt", "vbs", "xls", "xlsx", "zip", "7z",
    }
)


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


def is_domain(token: str) -> bool:
    """Strict hostname test: dotted labels, alphabetic TLD, not a file name."""
    token = token.rstrip(".")
    if "." not in token or len(token) > 253:
        return False
    labels = token.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return False
    if not _TLD.match(labels[-1]):
        return False
    if labels[-1] in _FILE_EXTENSIONS:
        return False
    return True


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
    raw = refang(token.strip()).strip().strip(",;")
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
    if m and is_domain(m.group(2).lower()):
        return Classification("email", f"{m.group(1)}@{m.group(2).lower()}")

    # 7. URL
    m = _URL.match(raw)
    if m:
        scheme, host = m.group(1).lower(), m.group(2)
        hostname = host.rsplit("@", 1)[-1].split(":", 1)[0].strip("[]").lower()
        if is_domain(hostname) or _ip_kind(hostname):
            rest = raw[m.end(2):]
            return Classification("url", f"{scheme}://{host.lower()}{rest}")

    # 8. Domain
    if is_domain(raw.lower()):
        return Classification("domain", raw.lower().rstrip("."))

    # 9. Unclassified
    return Classification("text", raw)
