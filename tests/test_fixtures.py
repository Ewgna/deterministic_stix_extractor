"""Real-advisory fixtures under tests/fixtures/<CODE>/ (skipped when none exist)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from dstix import extract
from dstix.diff import diff_bundles
from dstix.emit import VALIDATOR_DISABLED, dumps

FIXTURES = Path(__file__).parent / "fixtures"
CASES = sorted(p for p in FIXTURES.iterdir() if (p / "page.html").is_file()) if FIXTURES.is_dir() else []


def _url(case: Path) -> str:
    source = case / "SOURCE"
    if source.is_file():
        for line in source.read_text(encoding="utf-8").splitlines():
            if line.startswith("http"):
                return line.strip()
    return f"https://www.cisa.gov/news-events/cybersecurity-advisories/{case.name.lower()}"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_fixture_extracts_deterministically(case: Path):
    html = (case / "page.html").read_text(encoding="utf-8", errors="replace")
    b1, r = extract(html, _url(case))
    b2, _ = extract(html, _url(case))
    assert dumps(b1) == dumps(b2)
    assert r.meta.alert_code == case.name
    assert r.observables or r.cves, "fixture yielded neither observables nor CVEs"


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_fixture_passes_validator(case: Path):
    stix2validator = pytest.importorskip("stix2validator")
    html = (case / "page.html").read_text(encoding="utf-8", errors="replace")
    bundle, _ = extract(html, _url(case))
    results = stix2validator.validate_string(dumps(bundle), stix2validator.ValidationOptions(strict=True, disabled=VALIDATOR_DISABLED))
    assert results.is_valid, [str(e) for e in results.errors] + [str(w) for w in results.warnings]


@pytest.mark.parametrize("case", [c for c in CASES if (c / "sidecar.json").is_file()], ids=lambda c: c.name)
def test_fixture_meets_recall_thresholds(case: Path):
    html = (case / "page.html").read_text(encoding="utf-8", errors="replace")
    bundle, _ = extract(html, _url(case))
    theirs = json.loads((case / "sidecar.json").read_text(encoding="utf-8"))
    expect = json.loads((case / "expect.json").read_text(encoding="utf-8")) if (case / "expect.json").is_file() else {}
    res = diff_bundles(bundle, theirs)
    core = res.restricted()  # everything except file:name, which CISA emits inconsistently
    assert core.recall >= expect.get("min_core_recall", expect.get("min_recall", 0.0)), res.render()
    assert len(core.extras) <= expect.get("max_core_extras", expect.get("max_extras", 10**6)), res.render()
    assert res.recall >= expect.get("min_recall", 0.0), res.render()
