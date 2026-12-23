"""CISA Known Exploited Vulnerabilities catalog, for optional CVE enrichment.

Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
(mirrored at https://github.com/cisagov/kev-data). Loaded from a local file or a
URL; never fetched implicitly, so default output does not depend on the network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .fetch import fetch_bytes

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def load_kev(source: str = KEV_URL) -> dict[str, dict[str, Any]]:
    """Return ``{CVE-ID: entry}`` from a KEV JSON file path or URL."""
    if source.lower().startswith(("http://", "https://")):
        data = json.loads(fetch_bytes(source).decode("utf-8"))
    else:
        data = json.loads(Path(source).read_text(encoding="utf-8"))
    return {e["cveID"].upper(): e for e in data.get("vulnerabilities", []) if "cveID" in e}
