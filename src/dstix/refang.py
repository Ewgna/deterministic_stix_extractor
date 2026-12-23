"""Undo the defanging conventions used in public threat reporting.

``refang`` is deliberately narrow: it reverses known, unambiguous substitutions
and nothing else. It never strips whitespace, changes no case except that a
rewritten scheme comes out as lowercase ``http``/``https``/``ftp``, and is
idempotent (``refang(refang(s)) == refang(s)``). Per-kind normalization such as
lowercasing domains belongs in :mod:`dstix.classify`.
"""

from __future__ import annotations

import re
from typing import Callable

# Order matters only where one rule's output could feed another; none here do,
# so the list is ordered for readability. All patterns are case-insensitive.
_RULES: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    # Scheme obfuscation. Anchored on the trailing "://" so plain words like
    # "hxxp" in prose are left alone. The rewritten scheme is lowercase.
    (
        re.compile(r"\bh(?:xx|\*\*|\[tt\]|\(tt\))p(s?)(?=(?:\[:\]|\(:\)|:)//)", re.I),
        lambda m: "http" + m.group(1).lower(),
    ),
    (re.compile(r"\bfxp(?=(?:\[:\]|\(:\)|:)//)", re.I), "ftp"),
    # Bracketed scheme separator: "[:]//" or "(:)//".
    (re.compile(r"[\[(]:[\])]//"), "://"),
    # Bracketed, braced, parenthesised or escaped dots.
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\\\."), "."),
    # Spelled-out dot: "example[dot]com", "example(dot)com".
    (re.compile(r"[\[(]dot[\])]", re.I), "."),
    # At-sign variants.
    (re.compile(r"\[@\]|\(@\)|[\[(]at[\])]", re.I), "@"),
)


def refang(text: str) -> str:
    """Return ``text`` with defanging substitutions reversed.

    >>> refang("hxxps://evil[.]example[.]com/x")
    'https://evil.example.com/x'
    >>> refang("Pinkipinevazzey[.]pw")
    'Pinkipinevazzey.pw'
    >>> refang("user[at]example(dot)org")
    'user@example.org'
    """
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text


def is_defanged(text: str) -> bool:
    """True when ``refang`` would change ``text``."""
    return refang(text) != text
