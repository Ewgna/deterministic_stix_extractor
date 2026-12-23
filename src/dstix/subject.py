"""Derive the advisory's *subject* (one malware family or one threat actor) from its title.

This is the coarse, advisory-level attribution CISA's own sidecars use: every
indicator in a LummaC2 advisory ``indicates`` LummaC2. It is derived from the
title only, by fixed patterns, and every object or relationship built on it
says so in its ``description``. Nothing here reads the body text; per-indicator
attribution is analyst work, not extraction (SPEC §5.4).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

#: "#StopRansomware: Medusa Ransomware", "#StopRansomware: Ghost (Cring) Ransomware"
_STOP_RANSOMWARE = re.compile(r"^#?StopRansomware:\s*(?P<name>.+?)\s+Ransomware\b", re.I)
#: "… Deploy LummaC2 Malware to …", "… Medusa Ransomware …", "… RedLine Stealer …"
_FAMILY = re.compile(
    r"\b(?P<name>[A-Z][\w\-]*)\s+(?P<kind>Malware|Ransomware|Infostealer|Stealer|Backdoor|Botnet|Trojan|Wiper|Loader|RAT)\b"
)
#: Leading noun phrase ending in "Actors": "Russian Military Cyber Actors Target …"
_ACTORS = re.compile(
    r"^(?:#?\w+:\s*)?(?P<name>(?:[A-Z][\w\-’']*\s+){1,5}(?:Cyber\s+)?(?:Threat\s+)?Actors)\b"
)
_GENERIC_ACTORS = {"threat actors", "cyber actors", "cyber threat actors", "malicious cyber actors", "malicious actors"}
_KIND_TO_TYPE = {
    "ransomware": "ransomware", "infostealer": "spyware", "stealer": "spyware", "backdoor": "backdoor",
    "botnet": "bot", "trojan": "trojan", "wiper": "wiper", "loader": "dropper", "rat": "remote-access-trojan",
}


@dataclass(frozen=True)
class Subject:
    kind: str                       # "malware" | "threat-actor"
    name: str
    malware_types: tuple[str, ...] = ()


def subject_from_title(title: str) -> Optional[Subject]:
    """Return the advisory subject, or ``None`` when the title names none.

    >>> subject_from_title("#StopRansomware: Medusa Ransomware")
    Subject(kind='malware', name='Medusa', malware_types=('ransomware',))
    >>> subject_from_title("Threat Actors Deploy LummaC2 Malware to Exfiltrate Sensitive Data")
    Subject(kind='malware', name='LummaC2', malware_types=())
    >>> subject_from_title("Russian Military Cyber Actors Target US and Global Critical Infrastructure").name
    'Russian Military Cyber Actors'
    >>> subject_from_title("2023 Top Routinely Exploited Vulnerabilities") is None
    True
    """
    title = title.strip()
    m = _STOP_RANSOMWARE.search(title)
    if m:
        return Subject("malware", m.group("name").strip(), ("ransomware",))
    m = _FAMILY.search(title)
    if m and m.group("name").lower() not in {"deploy", "the", "new", "using", "deploying", "with", "top", "a"}:
        kind = m.group("kind").lower()
        types = (_KIND_TO_TYPE[kind],) if kind in _KIND_TO_TYPE else ()
        return Subject("malware", m.group("name"), types)
    m = _ACTORS.search(title)
    if m:
        name = re.sub(r"[’']$", "", m.group("name").strip())
        if name.lower() not in _GENERIC_ACTORS:
            return Subject("threat-actor", name)
    return None
