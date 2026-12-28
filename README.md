# deterministic_stix_extractor

Turn a public CISA / JCDC cybersecurity advisory into a STIX 2.1 bundle whose
object IDs are stable across runs, so bundles can be diffed, re-generated and
de-duplicated without a database in the middle.

- **Input:** an advisory URL or a saved `page.html`.
- **Output:** indicators, vulnerabilities and one report, serialized canonically.
- **Determinism:** every ID is UUIDv5 over the object's content; timestamps come
  from the advisory, not the clock. Two runs are byte-identical.
- **Correctness oracle:** `stix2_validator --strict --disable 103,302` on every
  bundle, and a recall/precision diff against CISA's own STIX sidecar where one exists.
- **Dependencies:** none at runtime. `pytest` and `stix2-validator` for development.

Read [SPEC.md](SPEC.md) before changing behaviour; it records what was verified
about CISA's data and why each rule exists.

## Install

```sh
git clone https://github.com/Ewgna/deterministic_stix_extractor.git
cd deterministic_stix_extractor
python -m venv .venv && . .venv/bin/activate      # .venv\Scripts\activate on Windows
pip install -e ".[dev]"
pytest
```

## Use

```sh
# From a live page (run from a normal network; cisa.gov blocks datacenter egress)
dstix extract https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141b --out aa25-141b.json

# From a page saved in a browser
dstix extract tests/fixtures/AA25-141B/page.html --out aa25-141b.json

# With KEV annotation, canonical ATT&CK objects, and TIP-style global ids
python scripts/update_attack.py 17.1 latest     # once; caches ~3.5 MB indexes under ~/.cache/dstix/attack
python scripts/update_attack.py --domain ics 17.1 latest   # for OT advisories that cite T08xx / TA01xx
dstix extract tests/fixtures/AA25-141B/page.html --kev --attack --id-scope global --out aa25-141b.json
dstix validate aa25-141b.json --attack

# Conformance gate
dstix validate aa25-141b.json

# Recall against CISA's sidecar
dstix diff aa25-141b.json tests/fixtures/AA25-141B/sidecar.json
```

## Fixtures

Real advisory pages and their sidecars live under `tests/fixtures/<ALERTCODE>/`
and are what the test suite measures against. Fetch one with:

```sh
python scripts/fetch_fixture.py AA26-281A AA26-293A AA24-249A AA25-071A AA24-317A
```

then edit the generated `expect.json` thresholds once you have looked at the diff.
See `tests/fixtures/README.md`.

## Status

v0.2 (Phase 2). Six real advisories in `tests/fixtures/`, five of them held out
when the parser was written. Core indicator-pair recall/precision against
CISA's own STIX sidecars (core = everything except `file:name`, which CISA
emits inconsistently and which is scored separately):

| fixture | ours / CISA | core recall | core precision | file:name shared / miss / extra |
|---|---|---|---|---|
| AA24-249A | 134 / 208 | 0.819 | 0.986 | 4 / 5 / 81 |
| AA25-071A | 29 / 33 | 0.659 | 1.000 | 6 / 2 / 1 |
| AA25-141B | 129 / 125 | 0.956 | 1.000 | 0 / 2 / 0 |
| AA26-281A | 765 / 773 | 0.973 | 0.996 | 28 / 5 / 3 |
| AA26-293A | 19 / 19 | 0.864 | 1.000 | 0 / 0 / 0 |

Every remaining core miss is either a value that does not appear in the
advisory HTML or a case where we disagree with the sidecar on purpose (script
names labeled as domains, IPs inside command lines). `tests/fixtures/README.md`
has the breakdown; SPEC §10 has the phase plan.

Emitted per advisory: indicators (single values and compound file patterns),
vulnerabilities (optionally annotated from the CISA KEV catalog with `--kev`),
attack-patterns for every ATT&CK id in the tactic tables (with `--attack`, the
canonical ATT&CK objects from the release the advisory declares), one `malware` or
`threat-actor` subject when the title names one, and advisory-level
relationships (`indicates`, `uses`, `exploits`/`targets`) that say so in their
description. One `report` ties it together.

## License

Apache-2.0. Copyright 2026 Leo Williamson.
