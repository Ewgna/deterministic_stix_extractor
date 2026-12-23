#!/usr/bin/env python3
"""Thin wrapper: ``python scripts/fetch_fixture.py AA26-281A AA26-293A ... [--out DIR] [--force]``.

Equivalent to ``dstix fetch-fixture``; exists so a fixture can be fetched from a
checkout without ``pip install -e .``.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from dstix.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main(["fetch-fixture", *sys.argv[1:]]))
