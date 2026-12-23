#!/usr/bin/env python3
"""Regenerate src/dstix/data/tlds.py from IANA's root-zone list (run from a network that can reach data.iana.org)."""

from __future__ import annotations

import sys
import urllib.request
from pathlib import Path

URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"
OUT = Path(__file__).resolve().parents[1] / "src" / "dstix" / "data" / "tlds.py"
AMBIGUOUS = {"am", "md", "mov", "ms", "pl", "pm", "ps", "py", "rs", "sh", "so", "zip"}


def main() -> int:
    text = urllib.request.urlopen(URL, timeout=30).read().decode("ascii")
    lines = text.splitlines()
    version = lines[0].lstrip("# ").strip()
    tlds = sorted(l.strip().lower() for l in lines[1:] if l.strip() and not l.startswith("#"))
    body = ",\n".join("    " + ", ".join(repr(t) for t in tlds[i : i + 10]) for i in range(0, len(tlds), 10))
    OUT.write_text(
        f'"""IANA root-zone TLD list, vendored so the package stays dependency-free.\n\n'
        f"Source: {URL}\n{version}\nRegenerate with ``python scripts/update_tlds.py``.\n\"\"\"\n\n"
        f"TLD_LIST_VERSION = {version.split(',')[0].split()[-1]!r}\n\n"
        "#: TLDs that are also common file extensions in IOC tables. A bare two-label\n"
        "#: token ending in one of these (``bbscan.py``, ``archive.zip``) is treated as a\n"
        "#: file name unless it was defanged or has three or more labels.\n"
        f"AMBIGUOUS_TLDS = frozenset({sorted(AMBIGUOUS)!r})\n\n"
        f"TLDS = frozenset((\n{body},\n))\n"
    )
    print(f"wrote {OUT} ({len(tlds)} TLDs, {version})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
